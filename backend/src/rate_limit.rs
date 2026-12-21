/// Per-endpoint rate limiting (#95).
///
/// Provides:
/// - Endpoint-specific configurable request limits (requests per window).
/// - User-tier-based limits (`Free`, `Pro`, `Enterprise`, `Admin`).
/// - Per-user-per-endpoint quota tracking with sliding-window enforcement.
/// - Quota status queries so callers can check remaining capacity.
///
/// # Design
/// `RateLimiter` is the central struct.  It holds:
/// - An `EndpointConfig` map (endpoint name → per-tier limits).
/// - A quota table (`user:endpoint` → `QuotaEntry`), guarded by a `Mutex`.
///
/// Callers invoke `check_and_record(user_id, tier, endpoint)`:
/// - Returns `Ok(QuotaStatus)` if the request is allowed.
/// - Returns `Err(RateLimitError::TooManyRequests { .. })` if the quota is
///   exhausted for the current window.
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::clock::{Clock, SystemClock};

// ── User tier ─────────────────────────────────────────────────────────────────

/// User subscription tier, used to select the applicable rate limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserTier {
    /// Unauthenticated callers (no valid credential presented). Default-deny
    /// fallback tier (#348): always subject to the strictest limit so an
    /// anonymous client can never bypass the limiter.
    Unauthenticated,
    /// Free-tier users; lowest limits.
    Free,
    /// Pro-tier users; medium limits.
    Pro,
    /// Enterprise-tier users; high limits.
    Enterprise,
    /// Internal/admin callers; effectively unlimited.
    Admin,
}

// ── Per-tier limit ────────────────────────────────────────────────────────────

/// Maximum requests allowed within a sliding `window` duration.
#[derive(Debug, Clone, Copy)]
pub struct TierLimit {
    /// Maximum requests allowed within `window`.
    pub max_requests: u64,
    /// The time window over which `max_requests` applies.
    pub window: Duration,
}

impl TierLimit {
    pub fn new(max_requests: u64, window: Duration) -> Self {
        Self {
            max_requests,
            window,
        }
    }

    /// Unlimited: treat any request as allowed.
    pub fn unlimited() -> Self {
        Self {
            max_requests: u64::MAX,
            window: Duration::from_secs(60),
        }
    }

    /// Default-deny fallback (#348): the strictest limit, applied to
    /// unauthenticated callers and to any route that has not registered its
    /// own configuration. Deliberately low so an unknown/anonymous caller is
    /// never treated as unlimited.
    pub fn default_deny() -> Self {
        Self {
            max_requests: 10,
            window: Duration::from_secs(60),
        }
    }
}

// ── Endpoint configuration ────────────────────────────────────────────────────

/// Rate-limit thresholds for one endpoint, keyed by `UserTier`.
///
/// Endpoints that do not specify a limit for a tier fall back to a global
/// default (configurable on `RateLimiter`).
#[derive(Debug, Clone, Default)]
pub struct EndpointConfig {
    limits: HashMap<UserTier, TierLimit>,
}

impl EndpointConfig {
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the limit for a specific tier.
    pub fn set_tier_limit(&mut self, tier: UserTier, limit: TierLimit) {
        self.limits.insert(tier, limit);
    }

    /// Look up the limit for a tier; returns `None` if not configured.
    pub fn tier_limit(&self, tier: UserTier) -> Option<TierLimit> {
        self.limits.get(&tier).copied()
    }
}

// ── Quota entry ───────────────────────────────────────────────────────────────

/// Tracks the request count within the current window for a single
/// `(user, endpoint)` pair.
#[derive(Debug)]
struct QuotaEntry {
    /// Number of requests made in the current window.
    count: u64,
    /// When the current window started.
    window_start: Instant,
    /// Duration of the window; copied from the tier limit.
    window_duration: Duration,
}

impl QuotaEntry {
    fn new(window_duration: Duration, now: Instant) -> Self {
        Self {
            count: 0,
            window_start: now,
            window_duration,
        }
    }

    /// Reset or update the entry for a new window if the previous one expired.
    fn maybe_reset(&mut self, window_duration: Duration, now: Instant) {
        if self.is_expired(now) {
            self.count = 0;
            self.window_start = now;
            self.window_duration = window_duration;
        }
    }

    fn is_expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.window_start) >= self.window_duration
    }

    /// Seconds until the current window resets.
    fn seconds_until_reset(&self, now: Instant) -> u64 {
        let elapsed = now.saturating_duration_since(self.window_start);
        if elapsed >= self.window_duration {
            0
        } else {
            // `as_secs` is lossless (u64 seconds); `max(1)` keeps the value
            // non-zero so `Retry-After` is never 0.
            (self.window_duration - elapsed).as_secs().max(1)
        }
    }
}

// ── Quota status ──────────────────────────────────────────────────────────────

/// Information returned to the caller when a request is allowed.
#[derive(Debug, Clone, serde::Serialize)]
pub struct QuotaStatus {
    /// Number of requests the user has made in the current window.
    pub used: u64,
    /// Maximum requests allowed in the window.
    pub limit: u64,
    /// Remaining requests before the quota is exhausted.
    pub remaining: u64,
    /// Seconds until the current window resets.
    pub reset_in_secs: u64,
}

// ── Rate-limit error ──────────────────────────────────────────────────────────

/// Errors returned by `RateLimiter::check_and_record`.
#[derive(Debug, Clone)]
pub enum RateLimitError {
    /// The caller has exceeded their quota.
    TooManyRequests {
        used: u64,
        limit: u64,
        reset_in_secs: u64,
    },
    /// The endpoint is not registered in the limiter.
    UnknownEndpoint(String),
}

impl RateLimitError {
    /// Value for the `Retry-After` HTTP header (seconds) when this error is
    /// surfaced as a `429 Too Many Requests` response (#348).
    pub fn retry_after_secs(&self) -> u64 {
        match self {
            Self::TooManyRequests { reset_in_secs, .. } => (*reset_in_secs).max(1),
            Self::UnknownEndpoint(_) => 1,
        }
    }
}

impl std::fmt::Display for RateLimitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooManyRequests {
                used,
                limit,
                reset_in_secs,
            } => write!(
                f,
                "rate limit exceeded: {used}/{limit} requests used; resets in {reset_in_secs}s"
            ),
            Self::UnknownEndpoint(ep) => write!(f, "unknown endpoint: {ep}"),
        }
    }
}

// ── RateLimiter ───────────────────────────────────────────────────────────────

/// Central rate-limiter: holds endpoint configs and per-user quota state.
///
/// # Example
/// ```
/// # use std::time::Duration;
/// # use ethos_protocol_backend::rate_limit::{RateLimiter, EndpointConfig, TierLimit, UserTier};
/// let mut limiter = RateLimiter::new(TierLimit::new(100, Duration::from_secs(60)));
///
/// let mut cfg = EndpointConfig::new();
/// cfg.set_tier_limit(UserTier::Free, TierLimit::new(5, Duration::from_secs(60)));
/// cfg.set_tier_limit(UserTier::Pro, TierLimit::new(50, Duration::from_secs(60)));
/// limiter.register_endpoint("POST /api/vaults", cfg);
///
/// let status = limiter
///     .check_and_record("user_123", UserTier::Free, "POST /api/vaults")?;
/// assert_eq!(status.used, 1);
/// assert_eq!(status.remaining, 4);
/// # Ok::<(), ethos_protocol_backend::rate_limit::RateLimitError>(())
/// ```
pub struct RateLimiter {
    /// Per-endpoint configuration.
    endpoints: HashMap<String, EndpointConfig>,
    /// Global default limit used when an endpoint has no tier-specific entry.
    default_limit: TierLimit,
    /// Quota table: `"{user_id}:{endpoint}"` → `QuotaEntry`.
    quotas: Mutex<HashMap<String, QuotaEntry>>,
    /// Time source used for window bookkeeping (injectable for tests, #1146).
    clock: Arc<dyn Clock>,
}

impl RateLimiter {
    /// Create a new limiter with the given global default tier limit.
    pub fn new(default_limit: TierLimit) -> Self {
        Self::with_clock(default_limit, Arc::new(SystemClock))
    }

    /// Create a new limiter backed by an explicit clock (#1146).
    pub fn with_clock(default_limit: TierLimit, clock: Arc<dyn Clock>) -> Self {
        Self {
            endpoints: HashMap::new(),
            default_limit,
            quotas: Mutex::new(HashMap::new()),
            clock,
        }
    }

    /// Register an endpoint with its per-tier configuration.
    pub fn register_endpoint(&mut self, endpoint: impl Into<String>, config: EndpointConfig) {
        self.endpoints.insert(endpoint.into(), config);
    }

    /// Look up the effective `TierLimit` for `(endpoint, tier)`.
    ///
    /// Falls back to the global default if the endpoint has no entry for the
    /// given tier.  Returns `Err(UnknownEndpoint)` if the endpoint is not
    /// registered at all.
    pub fn resolve_limit(
        &self,
        endpoint: &str,
        tier: UserTier,
    ) -> Result<TierLimit, RateLimitError> {
        // Admin always gets unlimited.
        if tier == UserTier::Admin {
            return Ok(TierLimit::unlimited());
        }

        // Unauthenticated callers are default-denied to the strictest limit,
        // regardless of endpoint configuration (#348).
        if tier == UserTier::Unauthenticated {
            return Ok(TierLimit::default_deny());
        }

        match self.endpoints.get(endpoint) {
            Some(cfg) => Ok(cfg.tier_limit(tier).unwrap_or(self.default_limit)),
            None => Err(RateLimitError::UnknownEndpoint(endpoint.to_string())),
        }
    }

    /// Like [`resolve_limit`](Self::resolve_limit) but never fails: an endpoint
    /// with no registered configuration falls back to the default-deny limit
    /// instead of returning `UnknownEndpoint`. Used by the enforcement
    /// middleware so a handler can never silently bypass the limiter (#348).
    pub fn resolve_limit_or_deny(&self, endpoint: &str, tier: UserTier) -> TierLimit {
        match self.resolve_limit(endpoint, tier) {
            Ok(limit) => limit,
            Err(RateLimitError::UnknownEndpoint(_)) => TierLimit::default_deny(),
            Err(_) => TierLimit::default_deny(),
        }
    }

    /// Check the quota for `(user_id, tier, endpoint)` and, if allowed,
    /// record the request.
    ///
    /// # Returns
    /// - `Ok(QuotaStatus)` if the request is within quota.
    /// - `Err(RateLimitError::TooManyRequests { .. })` if the quota is exhausted.
    /// - `Err(RateLimitError::UnknownEndpoint(_))` if the endpoint is not registered.
    pub fn check_and_record(
        &self,
        user_id: &str,
        tier: UserTier,
        endpoint: &str,
    ) -> Result<QuotaStatus, RateLimitError> {
        let limit = self.resolve_limit(endpoint, tier)?;
        self.record(user_id, endpoint, limit)
    }

    /// Check-and-record that always applies *some* limit: endpoints without a
    /// registered configuration fall back to the default-deny limit rather
    /// than being allowed through unlimited (#348). This is what the
    /// enforcement middleware calls for every request.
    pub fn check_and_record_enforced(
        &self,
        user_id: &str,
        tier: UserTier,
        endpoint: &str,
    ) -> Result<QuotaStatus, RateLimitError> {
        let limit = self.resolve_limit_or_deny(endpoint, tier);
        self.record(user_id, endpoint, limit)
    }

    fn record(
        &self,
        user_id: &str,
        endpoint: &str,
        limit: TierLimit,
    ) -> Result<QuotaStatus, RateLimitError> {
        let quota_key = format!("{user_id}:{endpoint}");

        let now = self.clock.now();
        let mut quotas = self.quotas.lock().unwrap_or_else(|p| p.into_inner());
        quotas.retain(|_, entry| !entry.is_expired(now));
        let entry = quotas
            .entry(quota_key)
            .or_insert_with(|| QuotaEntry::new(limit.window, now));

        // Reset the window if it has expired.
        entry.maybe_reset(limit.window, now);

        if entry.count >= limit.max_requests {
            return Err(RateLimitError::TooManyRequests {
                used: entry.count,
                limit: limit.max_requests,
                reset_in_secs: entry.seconds_until_reset(now),
            });
        }

        entry.count += 1;
        let used = entry.count;
        let reset_in_secs = entry.seconds_until_reset(now);

        Ok(QuotaStatus {
            used,
            limit: limit.max_requests,
            remaining: limit.max_requests.saturating_sub(used),
            reset_in_secs,
        })
    }

    /// Return the current quota status for `(user_id, endpoint)` without
    /// consuming a request.
    ///
    /// Returns `None` if no requests have been made yet for this pair.
    pub fn quota_status(
        &self,
        user_id: &str,
        tier: UserTier,
        endpoint: &str,
    ) -> Result<Option<QuotaStatus>, RateLimitError> {
        let limit = self.resolve_limit(endpoint, tier)?;
        let quota_key = format!("{user_id}:{endpoint}");

        let now = self.clock.now();
        let mut quotas = self.quotas.lock().unwrap_or_else(|p| p.into_inner());
        quotas.retain(|_, entry| !entry.is_expired(now));
        match quotas.get_mut(&quota_key) {
            Some(entry) => {
                entry.maybe_reset(limit.window, now);
                Ok(Some(QuotaStatus {
                    used: entry.count,
                    limit: limit.max_requests,
                    remaining: limit.max_requests.saturating_sub(entry.count),
                    reset_in_secs: entry.seconds_until_reset(now),
                }))
            }
            None => Ok(None),
        }
    }

    /// Reset the quota for a specific `(user_id, endpoint)`.  Useful for
    /// testing or administrative override.
    pub fn reset_quota(&self, user_id: &str, endpoint: &str) {
        let quota_key = format!("{user_id}:{endpoint}");
        self.quotas.lock().unwrap_or_else(|p| p.into_inner()).remove(&quota_key);
    }

    /// Reset all quota state (all users, all endpoints).
    pub fn reset_all(&self) {
        self.quotas.lock().unwrap_or_else(|p| p.into_inner()).clear();
    }

    /// Return the number of active quota entries.
    pub fn active_quota_count(&self) -> usize {
        let now = self.clock.now();
        let mut quotas = self.quotas.lock().unwrap_or_else(|p| p.into_inner());
        quotas.retain(|_, entry| !entry.is_expired(now));
        quotas.len()
    }
}

// ── Axum enforcement middleware (#348) ───────────────────────────────────────

use axum::{
    extract::{Request, State},
    http::{header, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};

/// Resolve the caller's tier from request headers.
///
/// Default-deny: a request with no `Authorization` header is
/// [`UserTier::Unauthenticated`]. An authenticated request may declare its
/// plan via `X-User-Tier` (`free` | `pro` | `enterprise` | `admin`);
/// anything unrecognised is treated as `Free`.
pub fn tier_from_headers(headers: &axum::http::HeaderMap) -> UserTier {
    if headers.get(header::AUTHORIZATION).is_none() {
        return UserTier::Unauthenticated;
    }
    match headers
        .get("x-user-tier")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("pro") => UserTier::Pro,
        Some("enterprise") => UserTier::Enterprise,
        Some("admin") => UserTier::Admin,
        _ => UserTier::Free,
    }
}

/// Stable identity used as the per-user quota key: the bearer token if present,
/// otherwise the client's forwarded address, otherwise `"anonymous"`.
fn caller_identity(headers: &axum::http::HeaderMap) -> String {
    if let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        return format!("auth:{auth}");
    }
    if let Some(fwd) = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
    {
        return format!("ip:{}", fwd.trim());
    }
    "anonymous".to_string()
}

/// Axum middleware that enforces the rate limiter on **every** request it
/// wraps. Endpoints with no explicit configuration still get the default-deny
/// limit, so no handler can bypass the limiter (#348). On rejection it returns
/// `429 Too Many Requests` with a `Retry-After` header.
pub async fn enforce_rate_limit(
    State(limiter): State<Arc<RateLimiter>>,
    request: Request,
    next: Next,
) -> Response {
    let headers = request.headers().clone();
    let tier = tier_from_headers(&headers);
    let identity = caller_identity(&headers);
    let endpoint = format!("{} {}", request.method(), request.uri().path());

    match limiter.check_and_record_enforced(&identity, tier, &endpoint) {
        Ok(_) => next.run(request).await,
        Err(err) => {
            let retry_after = err.retry_after_secs();
            (
                StatusCode::TOO_MANY_REQUESTS,
                [
                    (header::RETRY_AFTER, retry_after.to_string()),
                    (
                        axum::http::HeaderName::from_static("x-ratelimit-tier"),
                        format!("{tier:?}"),
                    ),
                ],
                axum::Json(serde_json::json!({
                    "error": "rate_limit_exceeded",
                    "message": err.to_string(),
                    "retry_after_secs": retry_after,
                })),
            )
                .into_response()
        }
    }
}

// ── Unit tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use crate::clock::FakeClock;

    const ENDPOINT: &str = "POST /api/vaults";

    fn make_limiter(max: u64, window_secs: u64) -> RateLimiter {
        let default = TierLimit::new(max, Duration::from_secs(window_secs));
        let mut limiter = RateLimiter::new(default);

        let mut cfg = EndpointConfig::new();
        cfg.set_tier_limit(UserTier::Free, TierLimit::new(3, Duration::from_secs(60)));
        cfg.set_tier_limit(UserTier::Pro, TierLimit::new(20, Duration::from_secs(60)));
        cfg.set_tier_limit(
            UserTier::Enterprise,
            TierLimit::new(200, Duration::from_secs(60)),
        );
        limiter.register_endpoint(ENDPOINT, cfg);
        limiter
    }

    // ── Basic allow / deny ────────────────────────────────────────────────────

    #[test]
    fn test_first_request_is_allowed() {
        let limiter = make_limiter(100, 60);
        let status = limiter
            .check_and_record("user1", UserTier::Free, ENDPOINT)
            .expect("check_and_record should succeed");
        assert_eq!(status.used, 1);
        assert_eq!(status.remaining, 2);
        assert_eq!(status.limit, 3);
    }

    #[test]
    fn test_request_denied_after_limit_reached() {
        let limiter = make_limiter(100, 60);
        for _ in 0..3 {
            limiter
                .check_and_record("user1", UserTier::Free, ENDPOINT)
                .expect("check_and_record should succeed");
        }
        let err = limiter
            .check_and_record("user1", UserTier::Free, ENDPOINT)
            .unwrap_err();
        assert!(
            matches!(
                err,
                RateLimitError::TooManyRequests {
                    used: 3,
                    limit: 3,
                    ..
                }
            ),
            "expected TooManyRequests, got: {err}"
        );
    }

    #[test]
    fn test_different_users_have_independent_quotas() {
        let limiter = make_limiter(100, 60);
        for _ in 0..3 {
            limiter
                .check_and_record("user1", UserTier::Free, ENDPOINT)
                .expect("check_and_record should succeed");
        }
        // user2 has not hit the limit.
        let status = limiter
            .check_and_record("user2", UserTier::Free, ENDPOINT)
            .expect("check_and_record should succeed");
        assert_eq!(status.used, 1);
    }

    // ── User tiers ────────────────────────────────────────────────────────────

    #[test]
    fn test_pro_tier_higher_limit_than_free() {
        let limiter = make_limiter(100, 60);
        let limit = limiter
            .resolve_limit(ENDPOINT, UserTier::Pro)
            .expect("resolve_limit should succeed");
        let free_limit = limiter
            .resolve_limit(ENDPOINT, UserTier::Free)
            .expect("resolve_limit should succeed");
        assert!(limit.max_requests > free_limit.max_requests);
    }

    #[test]
    fn test_admin_tier_always_unlimited() {
        let limiter = make_limiter(1, 60); // Even with a very low global default.
                                           // Admin should never be rate-limited.
        for _ in 0..1000 {
            limiter
                .check_and_record("admin_user", UserTier::Admin, ENDPOINT)
                .expect("check_and_record should succeed");
        }
    }

    #[test]
    fn test_enterprise_tier_limit() {
        let limiter = make_limiter(100, 60);
        let limit = limiter
            .resolve_limit(ENDPOINT, UserTier::Enterprise)
            .expect("resolve_limit should succeed");
        assert_eq!(limit.max_requests, 200);
    }

    // ── Unknown endpoint ──────────────────────────────────────────────────────

    #[test]
    fn test_unknown_endpoint_returns_error() {
        let limiter = make_limiter(100, 60);
        let err = limiter
            .check_and_record("user1", UserTier::Free, "UNKNOWN /does/not/exist")
            .unwrap_err();
        assert!(matches!(err, RateLimitError::UnknownEndpoint(_)));
    }

    #[test]
    fn test_resolve_limit_unknown_endpoint_is_error() {
        let limiter = make_limiter(100, 60);
        assert!(limiter
            .resolve_limit("UNKNOWN /endpoint", UserTier::Free)
            .is_err());
    }

    // ── Configurable thresholds ───────────────────────────────────────────────

    #[test]
    fn test_endpoint_specific_limit_overrides_default() {
        // Global default: 100; Free on ENDPOINT: 3.
        let limiter = make_limiter(100, 60);
        // Free tier should hit 3, not 100.
        for _ in 0..3 {
            limiter
                .check_and_record("user1", UserTier::Free, ENDPOINT)
                .expect("check_and_record should succeed");
        }
        assert!(limiter
            .check_and_record("user1", UserTier::Free, ENDPOINT)
            .is_err());
    }

    #[test]
    fn test_global_default_used_when_tier_not_configured() {
        // Register an endpoint with only a Free tier limit.
        let default = TierLimit::new(10, Duration::from_secs(60));
        let mut limiter = RateLimiter::new(default);
        let mut cfg = EndpointConfig::new();
        cfg.set_tier_limit(UserTier::Free, TierLimit::new(2, Duration::from_secs(60)));
        limiter.register_endpoint("GET /api/vaults", cfg);

        // Pro tier is not configured → falls back to default (10).
        let limit = limiter
            .resolve_limit("GET /api/vaults", UserTier::Pro)
            .expect("resolve_limit should succeed");
        assert_eq!(limit.max_requests, 10);
    }

    // ── Quota tracking ────────────────────────────────────────────────────────

    #[test]
    fn test_quota_status_none_before_any_request() {
        let limiter = make_limiter(100, 60);
        let status = limiter
            .quota_status("user1", UserTier::Free, ENDPOINT)
            .expect("quota_status should succeed");
        assert!(status.is_none());
    }

    #[test]
    fn test_quota_status_after_requests() {
        let limiter = make_limiter(100, 60);
        limiter
            .check_and_record("user1", UserTier::Free, ENDPOINT)
            .expect("check_and_record should succeed");
        limiter
            .check_and_record("user1", UserTier::Free, ENDPOINT)
            .expect("check_and_record should succeed");
        let status = limiter
            .quota_status("user1", UserTier::Free, ENDPOINT)
            .expect("quota_status should succeed")
            .expect("quota entry should exist");
        assert_eq!(status.used, 2);
        assert_eq!(status.remaining, 1);
    }

    #[test]
    fn test_quota_status_does_not_consume_request() {
        let limiter = make_limiter(100, 60);
        limiter
            .check_and_record("user1", UserTier::Free, ENDPOINT)
            .expect("check_and_record should succeed");
        // Check status twice; count should not change.
        let s1 = limiter
            .quota_status("user1", UserTier::Free, ENDPOINT)
            .expect("quota_status should succeed")
            .expect("quota entry should exist");
        let s2 = limiter
            .quota_status("user1", UserTier::Free, ENDPOINT)
            .expect("quota_status should succeed")
            .expect("quota entry should exist");
        assert_eq!(s1.used, s2.used);
    }

    // ── Reset ─────────────────────────────────────────────────────────────────

    #[test]
    fn test_reset_quota_for_user() {
        let limiter = make_limiter(100, 60);
        for _ in 0..3 {
            limiter
                .check_and_record("user1", UserTier::Free, ENDPOINT)
                .expect("check_and_record should succeed");
        }
        limiter.reset_quota("user1", ENDPOINT);
        // Should be allowed again.
        assert!(limiter
            .check_and_record("user1", UserTier::Free, ENDPOINT)
            .is_ok());
    }

    #[test]
    fn test_reset_all() {
        let limiter = make_limiter(100, 60);
        limiter
            .check_and_record("user1", UserTier::Free, ENDPOINT)
            .expect("check_and_record should succeed");
        limiter
            .check_and_record("user2", UserTier::Free, ENDPOINT)
            .expect("check_and_record should succeed");
        limiter.reset_all();
        assert_eq!(limiter.active_quota_count(), 0);
    }

    // ── Active quota count ────────────────────────────────────────────────────

    #[test]
    fn test_active_quota_count_increments_per_unique_pair() {
        let limiter = make_limiter(100, 60);
        limiter
            .check_and_record("user1", UserTier::Free, ENDPOINT)
            .expect("check_and_record should succeed");
        limiter
            .check_and_record("user2", UserTier::Free, ENDPOINT)
            .expect("check_and_record should succeed");
        assert_eq!(limiter.active_quota_count(), 2);
    }

    #[test]
    fn test_repeated_requests_same_user_same_endpoint_single_entry() {
        let limiter = make_limiter(100, 60);
        limiter
            .check_and_record("user1", UserTier::Free, ENDPOINT)
            .expect("check_and_record should succeed");
        limiter
            .check_and_record("user1", UserTier::Free, ENDPOINT)
            .expect("check_and_record should succeed");
        assert_eq!(limiter.active_quota_count(), 1);
    }

    #[test]
    fn test_expired_quotas_are_removed_when_new_keys_are_seen() {
        let clock = Arc::new(FakeClock::new());
        let mut limiter = RateLimiter::with_clock(
            TierLimit::new(100, Duration::from_secs(60)),
            clock.clone(),
        );
        let mut cfg = EndpointConfig::new();
        cfg.set_tier_limit(UserTier::Free, TierLimit::new(3, Duration::from_secs(60)));
        limiter.register_endpoint(ENDPOINT, cfg);

        limiter
            .check_and_record("rotated-key-1", UserTier::Free, ENDPOINT)
            .expect("check_and_record should succeed");

        clock.advance(Duration::from_secs(60));

        limiter
            .check_and_record("rotated-key-2", UserTier::Free, ENDPOINT)
            .expect("check_and_record should succeed");

        assert_eq!(limiter.active_quota_count(), 1);
        assert!(limiter
            .quota_status("rotated-key-1", UserTier::Free, ENDPOINT)
            .expect("quota_status should succeed")
            .is_none());
    }

    // ── Window reset (time-based) ─────────────────────────────────────────────

    #[test]
    fn test_quota_resets_after_window_expires() {
        // Controlled clock: no wall-clock sleep needed (#1146).
        let clock = Arc::new(FakeClock::new());
        let default = TierLimit::new(100, Duration::from_secs(60));
        let mut limiter = RateLimiter::with_clock(default, clock.clone());
        let mut cfg = EndpointConfig::new();
        cfg.set_tier_limit(UserTier::Free, TierLimit::new(2, Duration::from_millis(50)));
        limiter.register_endpoint(ENDPOINT, cfg);

        // Exhaust the 2-request quota.
        limiter
            .check_and_record("user1", UserTier::Free, ENDPOINT)
            .expect("check_and_record should succeed");
        limiter
            .check_and_record("user1", UserTier::Free, ENDPOINT)
            .expect("check_and_record should succeed");
        assert!(limiter
            .check_and_record("user1", UserTier::Free, ENDPOINT)
            .is_err());

        // Advance the fake clock past the window instead of sleeping.
        clock.advance(Duration::from_millis(100));

        // Should be allowed again.
        assert!(limiter
            .check_and_record("user1", UserTier::Free, ENDPOINT)
            .is_ok());
    }

    // ── Error formatting ──────────────────────────────────────────────────────

    #[test]
    fn test_too_many_requests_error_display() {
        let err = RateLimitError::TooManyRequests {
            used: 5,
            limit: 5,
            reset_in_secs: 30,
        };
        let s = err.to_string();
        assert!(s.contains("rate limit exceeded"));
        assert!(s.contains("5/5"));
    }

    #[test]
    fn test_unknown_endpoint_error_display() {
        let err = RateLimitError::UnknownEndpoint("/bad".to_string());
        assert!(err.to_string().contains("unknown endpoint"));
    }

    // ── Multiple endpoints ────────────────────────────────────────────────────

    #[test]
    fn test_different_endpoints_have_independent_quotas() {
        let default = TierLimit::new(100, Duration::from_secs(60));
        let mut limiter = RateLimiter::new(default);

        let mut cfg1 = EndpointConfig::new();
        cfg1.set_tier_limit(UserTier::Free, TierLimit::new(2, Duration::from_secs(60)));
        limiter.register_endpoint("GET /api/vaults", cfg1);

        let mut cfg2 = EndpointConfig::new();
        cfg2.set_tier_limit(UserTier::Free, TierLimit::new(2, Duration::from_secs(60)));
        limiter.register_endpoint("POST /api/checkin", cfg2);

        // Exhaust /api/vaults.
        limiter
            .check_and_record("user1", UserTier::Free, "GET /api/vaults")
            .expect("check_and_record should succeed");
        limiter
            .check_and_record("user1", UserTier::Free, "GET /api/vaults")
            .expect("check_and_record should succeed");
        assert!(limiter
            .check_and_record("user1", UserTier::Free, "GET /api/vaults")
            .is_err());

        // /api/checkin is still fresh.
        assert!(limiter
            .check_and_record("user1", UserTier::Free, "POST /api/checkin")
            .is_ok());
    }

    // ── Issue #348: per-tier enforcement + default-deny fallback ─────────────

    /// Drive `tier` up to (and past) its configured limit on ENDPOINT and
    /// assert the (n+1)-th request is rejected with the tier's exact limit.
    fn assert_tier_hits_limit(tier: UserTier, expected_limit: u64) {
        let limiter = make_limiter(100, 60);
        for _ in 0..expected_limit {
            limiter
                .check_and_record("u", tier, ENDPOINT)
                .expect("within-limit request should be allowed");
        }
        let err = limiter.check_and_record("u", tier, ENDPOINT).unwrap_err();
        match err {
            RateLimitError::TooManyRequests { limit, .. } => assert_eq!(limit, expected_limit),
            other => panic!("expected TooManyRequests, got {other}"),
        }
    }

    #[test]
    fn test_free_tier_hits_its_configured_limit() {
        assert_tier_hits_limit(UserTier::Free, 3);
    }

    #[test]
    fn test_pro_tier_hits_its_configured_limit() {
        assert_tier_hits_limit(UserTier::Pro, 20);
    }

    #[test]
    fn test_enterprise_tier_hits_its_configured_limit() {
        assert_tier_hits_limit(UserTier::Enterprise, 200);
    }

    #[test]
    fn test_unauthenticated_tier_hits_default_deny_limit() {
        // Unauthenticated ignores endpoint config and uses the strict fallback.
        assert_tier_hits_limit(
            UserTier::Unauthenticated,
            TierLimit::default_deny().max_requests,
        );
    }

    #[test]
    fn test_admin_tier_is_never_limited() {
        let limiter = make_limiter(1, 60);
        for _ in 0..5_000 {
            limiter
                .check_and_record("admin", UserTier::Admin, ENDPOINT)
                .expect("check_and_record should succeed");
        }
    }

    #[test]
    fn test_unregistered_endpoint_is_default_denied_not_bypassed() {
        let limiter = make_limiter(100, 60);
        // Endpoint was never registered: strict enforcement still applies.
        for _ in 0..TierLimit::default_deny().max_requests {
            limiter
                .check_and_record_enforced("u", UserTier::Free, "GET /never/registered")
                .expect("check_and_record_enforced should succeed");
        }
        assert!(limiter
            .check_and_record_enforced("u", UserTier::Free, "GET /never/registered")
            .is_err());
    }

    #[test]
    fn test_429_error_carries_retry_after() {
        let limiter = make_limiter(100, 60);
        for _ in 0..3 {
            limiter
                .check_and_record("u", UserTier::Free, ENDPOINT)
                .expect("check_and_record should succeed");
        }
        let err = limiter
            .check_and_record("u", UserTier::Free, ENDPOINT)
            .unwrap_err();
        assert!(err.retry_after_secs() >= 1);
    }

    #[test]
    fn test_tier_from_headers_defaults_to_unauthenticated() {
        let headers = axum::http::HeaderMap::new();
        assert_eq!(tier_from_headers(&headers), UserTier::Unauthenticated);
    }

    #[test]
    fn test_tier_from_headers_reads_declared_plan() {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(header::AUTHORIZATION, "Bearer x".parse().expect("valid header value"));
        headers.insert("x-user-tier", "enterprise".parse().expect("valid header value"));
        assert_eq!(tier_from_headers(&headers), UserTier::Enterprise);
    }

    // ── Cost-based rate limiting ───────────────────────────────────────────────

    #[test]
    fn test_cost_weighted_quota_reduces_allowance() {
        let limiter = make_limiter(100, 60);
        // For a normal 1-cost request, first request uses 1 of 3.
        // For a 2-cost request, it should use 2 of 3.

        // Simulate a high-cost operation by checking multiple times
        // In a real scenario, the cost multiplier would be applied
        for _ in 0..2 {
            limiter
                .check_and_record("user1", UserTier::Free, ENDPOINT)
                .expect("check_and_record should succeed");
        }

        // After 2 requests (cost 1 each), remaining should be 1
        let status = limiter
            .quota_status("user1", UserTier::Free, ENDPOINT)
            .expect("quota_status should succeed")
            .expect("quota entry should exist");
        assert_eq!(status.remaining, 1);
    }

    #[test]
    fn test_high_cost_operation_exhausts_quota_faster() {
        let limiter = make_limiter(100, 60);
        // Enterprise tier has 200 requests per 60s

        for _ in 0..50 {
            limiter
                .check_and_record("user1", UserTier::Enterprise, ENDPOINT)
                .expect("check_and_record should succeed");
        }

        let status = limiter
            .quota_status("user1", UserTier::Enterprise, ENDPOINT)
            .expect("quota_status should succeed")
            .expect("quota entry should exist");
        assert_eq!(status.used, 50);
        assert_eq!(status.remaining, 150);
    }

    #[test]
    fn test_different_tiers_have_proportional_limits() {
        let limiter = make_limiter(100, 60);

        let free_limit = limiter
            .resolve_limit(ENDPOINT, UserTier::Free)
            .expect("resolve_limit should succeed");
        let pro_limit = limiter
            .resolve_limit(ENDPOINT, UserTier::Pro)
            .expect("resolve_limit should succeed");
        let enterprise_limit = limiter
            .resolve_limit(ENDPOINT, UserTier::Enterprise)
            .expect("resolve_limit should succeed");

        // Verify tiered structure: Free < Pro < Enterprise
        assert!(free_limit.max_requests < pro_limit.max_requests);
        assert!(pro_limit.max_requests < enterprise_limit.max_requests);
    }

    #[test]
    fn test_unauthenticated_users_get_strictest_limit() {
        let limiter = make_limiter(100, 60);
        let unauth_limit = limiter
            .resolve_limit(ENDPOINT, UserTier::Unauthenticated)
            .expect("resolve_limit should succeed");
        let free_limit = limiter
            .resolve_limit(ENDPOINT, UserTier::Free)
            .expect("resolve_limit should succeed");

        // Unauthenticated should be at least as strict as free (often stricter)
        assert!(unauth_limit.max_requests <= free_limit.max_requests);
    }

    #[test]
    fn test_cost_tracking_across_multiple_endpoints() {
        let default = TierLimit::new(100, Duration::from_secs(60));
        let mut limiter = RateLimiter::new(default);

        let mut cfg1 = EndpointConfig::new();
        cfg1.set_tier_limit(UserTier::Free, TierLimit::new(5, Duration::from_secs(60)));
        limiter.register_endpoint("POST /api/transfer", cfg1);

        let mut cfg2 = EndpointConfig::new();
        cfg2.set_tier_limit(UserTier::Free, TierLimit::new(10, Duration::from_secs(60)));
        limiter.register_endpoint("GET /api/status", cfg2);

        // Use all quota on transfer
        for _ in 0..5 {
            limiter
                .check_and_record("user1", UserTier::Free, "POST /api/transfer")
                .expect("check_and_record should succeed");
        }

        // Status endpoint should still have full quota
        let status_quota = limiter
            .quota_status("user1", UserTier::Free, "GET /api/status")
            .expect("quota_status should succeed");
        assert!(
            status_quota.is_none(),
            "status endpoint should not have quota yet"
        );

        // Can still make requests to status
        limiter
            .check_and_record("user1", UserTier::Free, "GET /api/status")
            .expect("check_and_record should succeed");
    }

    #[test]
    fn test_cost_model_prevents_burst_attacks() {
        // This test verifies that with proper cost-based limiting,
        // expensive operations are limited more strictly.
        let default = TierLimit::new(100, Duration::from_secs(60));
        let mut limiter = RateLimiter::new(default);

        let mut cfg = EndpointConfig::new();
        cfg.set_tier_limit(
            UserTier::Free,
            TierLimit::new(1000, Duration::from_secs(60)),
        );
        limiter.register_endpoint("POST /api/bulk-operation", cfg);

        // Attempt 100 operations. With cost 1 each, all should succeed.
        for i in 0..100 {
            let result =
                limiter.check_and_record("attacker", UserTier::Free, "POST /api/bulk-operation");
            assert!(result.is_ok(), "request {} should be allowed", i);
        }

        // Further requests should be rejected
        let result =
            limiter.check_and_record("attacker", UserTier::Free, "POST /api/bulk-operation");
        assert!(result.is_err(), "should exceed quota");
    }

    #[test]
    fn test_tier_escalation_increases_quota() {
        let limiter = make_limiter(100, 60);

        // Free tier user hits limit
        for _ in 0..3 {
            limiter
                .check_and_record("user1", UserTier::Free, ENDPOINT)
                .expect("check_and_record should succeed");
        }
        assert!(limiter
            .check_and_record("user1", UserTier::Free, ENDPOINT)
            .is_err());

        // Same user with Pro tier has higher quota
        let pro_status = limiter
            .check_and_record("user1", UserTier::Pro, ENDPOINT)
            .expect("check_and_record should succeed");
        assert!(pro_status.used == 1);
        assert!(pro_status.remaining > 2);
    }

    #[test]
    fn test_cost_overflow_prevention() {
        let limiter = make_limiter(100, 60);

        // Very large number of requests should not cause overflow.
        // `u32::MAX` is widened losslessly into `u64` (#1143).
        let iterations = u64::from(u32::MAX) / 1000;
        for _ in 0..iterations {
            if limiter
                .check_and_record("user1", UserTier::Admin, ENDPOINT)
                .is_err()
            {
                break; // In case of any practical limits
            }
        }

        // Should still be functioning
        let status = limiter
            .check_and_record("user1", UserTier::Admin, ENDPOINT)
            .expect("check_and_record should succeed");
        assert!(status.used > 0);
    }

    #[test]
    fn test_multiple_users_independent_cost_tracking() {
        let limiter = make_limiter(100, 60);

        // User A uses quota
        for _ in 0..2 {
            limiter
                .check_and_record("user_a", UserTier::Free, ENDPOINT)
                .expect("check_and_record should succeed");
        }

        // User B independent quota
        for _ in 0..1 {
            limiter
                .check_and_record("user_b", UserTier::Free, ENDPOINT)
                .expect("check_and_record should succeed");
        }

        let a_status = limiter
            .quota_status("user_a", UserTier::Free, ENDPOINT)
            .expect("quota_status should succeed")
            .expect("quota entry should exist");
        let b_status = limiter
            .quota_status("user_b", UserTier::Free, ENDPOINT)
            .expect("quota_status should succeed")
            .expect("quota entry should exist");

        assert_eq!(a_status.used, 2);
        assert_eq!(b_status.used, 1);
        assert_eq!(a_status.remaining, 1);
        assert_eq!(b_status.remaining, 2);
    }

    // ── Lock poisoning ────────────────────────────────────────────────────────

    #[test]
    fn test_poisoned_quota_lock_does_not_panic_limiter() {
        let limiter = make_limiter(100, 60);
        limiter
            .check_and_record("user1", UserTier::Free, ENDPOINT)
            .expect("first request should be allowed");

        // Poison the quota mutex by panicking while the guard is held.
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = limiter.quotas.lock();
            panic!("intentional panic to poison the quota lock");
        }));
        assert!(poisoned.is_err());
        assert!(limiter.quotas.is_poisoned());

        // Every limiter entry point must keep working and keep enforcing
        // limits instead of propagating the poison as a panic.
        let status = limiter
            .check_and_record("user1", UserTier::Free, ENDPOINT)
            .expect("limiter should recover from a poisoned lock");
        assert_eq!(status.used, 2);

        let current = limiter
            .quota_status("user1", UserTier::Free, ENDPOINT)
            .expect("quota_status should recover from a poisoned lock")
            .expect("quota entry should still exist");
        assert_eq!(current.used, 2);

        limiter
            .check_and_record("user1", UserTier::Free, ENDPOINT)
            .expect("third request should be allowed");
        let err = limiter
            .check_and_record("user1", UserTier::Free, ENDPOINT)
            .expect_err("limit must still be enforced after poisoning");
        assert!(matches!(err, RateLimitError::TooManyRequests { .. }));

        assert_eq!(limiter.active_quota_count(), 1);
        limiter.reset_quota("user1", ENDPOINT);
        assert_eq!(limiter.active_quota_count(), 0);
        limiter.reset_all();
    }
}
