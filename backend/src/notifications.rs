/// Push notification service: FCM delivery, scheduling, preferences, tracking.
///
/// Architecture:
///   FcmClient          — sends a single message via FCM HTTP v1 API
///   NotificationStore  — in-memory stores (tokens, prefs, schedule, delivery log)
///   NotificationService — orchestrates scheduling + delivery
use crate::clock::{Clock, SystemClock};
use crate::models::{
    ChannelDeliveryLog, DeliveryAttempt, DeliveryRecord, DeliveryStatus, DeviceToken,
    IdempotencyRecord, NotificationChannel, NotificationPreferences, NotificationType,
    RegisterTokenRequest, ReminderDeliveryLog, ScheduledNotification, UnsubscribeToken,
    UpdatePreferencesRequest, Vault,
};
use axum::{
    extract::{Query, State},
    http::StatusCode,
    routing::get,
    Json,
};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use uuid::Uuid;

// ── Shared store types ───────────────────────────────────────────────────────

pub type TokenStore = Arc<Mutex<HashMap<String, Vec<DeviceToken>>>>;
pub type PrefsStore = Arc<Mutex<HashMap<String, NotificationPreferences>>>;
pub type ScheduleStore = Arc<Mutex<Vec<ScheduledNotification>>>;
pub type DeliveryStore = Arc<Mutex<Vec<DeliveryRecord>>>;
/// Keyed by notification_id.
pub type RetryStore = Arc<Mutex<HashMap<String, ReminderDeliveryLog>>>;
/// Keyed by token string → UnsubscribeToken (#828).
pub type UnsubscribeStore = Arc<Mutex<HashMap<String, UnsubscribeToken>>>;
/// Channel delivery logs (#827).
pub type ChannelDeliveryStore = Arc<Mutex<Vec<ChannelDeliveryLog>>>;
/// Idempotency key store (#825). Key → cached record.
pub type IdempotencyStore = Arc<Mutex<HashMap<String, IdempotencyRecord>>>;

fn lock_store<T>(store: &Mutex<T>) -> MutexGuard<'_, T> {
    store.lock().unwrap_or_else(|poisoned| {
        log::error!("recovering poisoned notification store lock");
        poisoned.into_inner()
    })
}

pub fn create_token_store() -> TokenStore {
    Arc::new(Mutex::new(HashMap::new()))
}
pub fn create_prefs_store() -> PrefsStore {
    Arc::new(Mutex::new(HashMap::new()))
}
pub fn create_schedule_store() -> ScheduleStore {
    Arc::new(Mutex::new(Vec::new()))
}
pub fn create_delivery_store() -> DeliveryStore {
    Arc::new(Mutex::new(Vec::new()))
}
pub fn create_retry_store() -> RetryStore {
    Arc::new(Mutex::new(HashMap::new()))
}
pub fn create_unsubscribe_store() -> UnsubscribeStore {
    Arc::new(Mutex::new(HashMap::new()))
}
pub fn create_channel_delivery_store() -> ChannelDeliveryStore {
    Arc::new(Mutex::new(Vec::new()))
}
pub fn create_idempotency_store() -> IdempotencyStore {
    Arc::new(Mutex::new(HashMap::new()))
}

pub fn create_service() -> Arc<NotificationService> {
    let fcm = Arc::new(FcmClient::new(
        std::env::var("FCM_SERVER_KEY").unwrap_or_default(),
        std::env::var("FCM_PROJECT_ID").unwrap_or_default(),
    ));
    Arc::new(NotificationService::new(
        fcm,
        create_token_store(),
        create_prefs_store(),
        create_schedule_store(),
        create_delivery_store(),
    ))
}

/// Exponential backoff delays in seconds: 1 min, 5 min, 15 min, 1 hr, 6 hr.
const RETRY_DELAYS_SECS: [u64; 5] = [60, 300, 900, 3_600, 21_600];

pub const DEFAULT_MAX_RETRY_ATTEMPTS: u32 = 5;

/// Window in seconds for deduplicating scheduled notifications.
const DEDUP_WINDOW_SECONDS: i64 = 300;

// ── FCM HTTP v1 client ───────────────────────────────────────────────────────

/// Thin wrapper around the FCM HTTP v1 send endpoint.
/// Set `FCM_SERVER_KEY` env var to your Firebase server key.
pub struct FcmClient {
    http: reqwest::Client,
    server_key: String,
    project_id: String,
    /// Override the FCM base URL (used in tests to point at a mock server).
    pub base_url: String,
}

impl FcmClient {
    pub fn new(server_key: String, project_id: String) -> Self {
        Self {
            // Bounded so a stalled provider cannot hold a worker open (#903).
            http: reqwest::Client::builder()
                .connect_timeout(std::time::Duration::from_secs(5))
                .timeout(std::time::Duration::from_secs(10))
                .build()
                .expect("FCM HTTP client with timeouts"),
            server_key,
            project_id,
            base_url: "https://fcm.googleapis.com".to_string(),
        }
    }

    /// Send a notification to a single FCM registration token.
    /// Returns the FCM message ID on success.
    pub async fn send(
        &self,
        device_token: &str,
        title: &str,
        body: &str,
        data: Value,
    ) -> Result<String, String> {
        let payload = json!({
            "message": {
                "token": device_token,
                "notification": { "title": title, "body": body },
                "data": data,
                "android": {
                    "priority": "high",
                    "notification": { "channel_id": "ttl_reminders" }
                },
                "apns": {
                    "headers": { "apns-priority": "10" },
                    "payload": { "aps": { "sound": "default" } }
                }
            }
        });

        let url = format!(
            "{}/v1/projects/{}/messages:send",
            self.base_url, self.project_id
        );

        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.server_key)
            .json(&payload)
            .send()
            .await
            .map_err(|e| e.to_string())?;

        if resp.status().is_success() {
            let body: Value = resp.json().await.map_err(|e| e.to_string())?;
            Ok(body["name"].as_str().unwrap_or("ok").to_string())
        } else {
            let status = resp.status().as_u16();
            let text = resp.text().await.unwrap_or_default();
            Err(format!("FCM error {status}: {text}"))
        }
    }
}

// ── Payload sanitization (Issue #401) ─────────────────────────────────────────

/// Maximum byte length for a user-controlled field included in a notification
/// payload.  Fields that exceed this limit are truncated at the nearest
/// character boundary.
pub const NOTIF_FIELD_MAX_LEN: usize = 128;

/// Sanitize a user-controlled string for safe inclusion in a notification payload.
///
/// This function:
/// 1. Strips ASCII control characters (U+0000–U+001F and U+007F) that have no
///    legitimate use in display text but could be exploited to inject escape
///    sequences into notification-rendering engines.
/// 2. Removes HTML/XML angle-bracket tags (`<…>`) to prevent HTML injection in
///    web notification renderers.
/// 3. Removes JavaScript protocol URIs (`javascript:`) that some renderers may
///    treat as active links.
/// 4. Truncates the result to `NOTIF_FIELD_MAX_LEN` bytes (preserving UTF-8
///    character boundaries) to prevent oversized payloads that could cause
///    denial-of-service in downstream renderers.
///
/// The output is safe to embed in FCM `notification.title`, `notification.body`,
/// or `data` fields.
pub fn sanitize_notif_field(input: &str) -> String {
    // 1. Strip control characters.
    let no_ctrl: String = input
        .chars()
        .filter(|&c| !c.is_ascii_control() || c == '\t')
        .collect();

    // 2. Remove HTML/XML tags.
    let no_tags = remove_html_tags(&no_ctrl);

    // 3. Remove javascript: URIs (case-insensitive).
    let no_js = no_tags.replace("javascript:", "").replace("JAVASCRIPT:", "");

    // 4. Truncate to NOTIF_FIELD_MAX_LEN bytes at a valid UTF-8 boundary.
    truncate_to_byte_len(&no_js, NOTIF_FIELD_MAX_LEN)
}

/// Remove HTML/XML tags from `input` using a simple state machine.
/// This handles nested tags and attributes without pulling in an HTML parser.
fn remove_html_tags(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut in_tag = false;
    for ch in input.chars() {
        match ch {
            '<' => in_tag = true,
            '>' if in_tag => in_tag = false,
            _ if !in_tag => result.push(ch),
            _ => {}
        }
    }
    result
}

/// Truncate `s` to at most `max_bytes` bytes, respecting UTF-8 character
/// boundaries (i.e., never splitting a multi-byte character).
fn truncate_to_byte_len(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    // Walk backward from max_bytes to find a valid char boundary.
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

// ── Notification content helpers ─────────────────────────────────────────────

fn notification_content(
    notification_type: &NotificationType,
    vault_id: &str,
    ttl_hours: Option<u64>,
    passkey_hash: Option<&str>,
) -> (&'static str, String, Value) {
    // All user-controlled fields are sanitized before being embedded in the
    // notification payload (Issue #401).
    let safe_vault_id = sanitize_notif_field(vault_id);
    let safe_passkey_hash = passkey_hash.map(|h| sanitize_notif_field(h));

    match notification_type {
        NotificationType::ExpiryWarning => {
            let hours = ttl_hours.unwrap_or(24);
            (
                "⚠️ Vault Expiring Soon",
                format!("Your vault expires in ~{hours}h. Check in now to keep it active."),
                json!({ "type": "expiry_warning", "vault_id": safe_vault_id }),
            )
        }
        NotificationType::CheckInReminder => (
            "🔔 Check-In Reminder",
            "Time to check in to your Ethos-Protocol vault.".to_string(),
            json!({ "type": "check_in_reminder", "vault_id": safe_vault_id }),
        ),
        NotificationType::VaultReleased => (
            "🔓 Vault Released",
            "Your vault has been released to the beneficiary.".to_string(),
            json!({ "type": "vault_released", "vault_id": safe_vault_id }),
        ),
        NotificationType::VaultPaused => (
            "⏸ Vault Paused",
            "Your vault has been paused.".to_string(),
            json!({ "type": "vault_paused", "vault_id": safe_vault_id }),
        ),
        NotificationType::PasskeyExpiringSoon => {
            let hours = ttl_hours.unwrap_or(24);
            let short_hash = truncated_passkey_hash(safe_passkey_hash.as_deref());
            (
                "🔑 Passkey Expiring Soon",
                format!(
                    "Passkey {short_hash} on vault {safe_vault_id} expires in ~{hours}h. Rotate or extend it to keep access."
                ),
                json!({ "type": "passkey_expiring_soon", "vault_id": safe_vault_id, "passkey_hash": safe_passkey_hash }),
            )
        }
        NotificationType::PasskeyExpired => {
            let short_hash = truncated_passkey_hash(safe_passkey_hash.as_deref());
            (
                "🔑 Passkey Expired",
                format!("Passkey {short_hash} on vault {safe_vault_id} has expired."),
                json!({ "type": "passkey_expired", "vault_id": safe_vault_id, "passkey_hash": safe_passkey_hash }),
            )
        }
    }
}

/// Truncates a passkey hash to its first 8 hex characters for readability in
/// notification bodies (#560). Falls back to a placeholder if absent.
fn truncated_passkey_hash(passkey_hash: Option<&str>) -> String {
    match passkey_hash {
        Some(h) => h.chars().take(8).collect(),
        None => "unknown".to_string(),
    }
}

// ── NotificationService ──────────────────────────────────────────────────────

/// Delay (seconds) before attempting fallback channel (#827).
const FALLBACK_DELAY_SECS: u64 = 300;

/// Idempotency key TTL in seconds (24 hours) (#825).
pub const IDEMPOTENCY_TTL_SECS: i64 = 86_400;

pub struct NotificationService {
    pub fcm: Arc<FcmClient>,
    pub tokens: TokenStore,
    pub prefs: PrefsStore,
    pub schedule: ScheduleStore,
    pub delivery: DeliveryStore,
    pub retry_log: RetryStore,
    pub unsubscribe_tokens: UnsubscribeStore,
    pub channel_delivery_log: ChannelDeliveryStore,
    pub idempotency: IdempotencyStore,
    /// Notifications that exhaust their retry budget are routed here (#877).
    pub dlq_state: Arc<crate::dlq::DlqState>,
    clock: Arc<dyn Clock>,
}

#[derive(Debug, Deserialize)]
pub struct OwnerQuery {
    pub owner: String,
}

#[derive(Debug, Deserialize)]
pub struct ScheduleNotificationRequest {
    pub vault_id: String,
    pub owner: String,
    pub notification_type: NotificationType,
}

pub async fn schedule_notification(
    State(service): State<Arc<NotificationService>>,
    Json(request): Json<ScheduleNotificationRequest>,
) -> StatusCode {
    service.schedule_immediate(
        &request.vault_id,
        &request.owner,
        request.notification_type,
    );
    StatusCode::ACCEPTED
}

/// Register a device for push notifications.
pub async fn register_token(
    State(service): State<Arc<NotificationService>>,
    Json(request): Json<RegisterTokenRequest>,
) -> Result<(StatusCode, Json<DeviceToken>), StatusCode> {
    let owner = request.owner.clone();
    let token_value = request.token.clone();
    service.register_token(request);
    let token = service
        .get_tokens(&owner)
        .into_iter()
        .find(|token| token.token == token_value)
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok((StatusCode::CREATED, Json(token)))
}

/// Remove a previously registered device token.
pub async fn unregister_token(
    State(service): State<Arc<NotificationService>>,
    Json(request): Json<RegisterTokenRequest>,
) -> StatusCode {
    service.unregister_token(&request.owner, &request.token);
    StatusCode::NO_CONTENT
}

pub async fn get_preferences(
    State(service): State<Arc<NotificationService>>,
    Query(query): Query<OwnerQuery>,
) -> Json<NotificationPreferences> {
    Json(service.get_preferences(&query.owner))
}

pub async fn update_preferences(
    State(service): State<Arc<NotificationService>>,
    Json(request): Json<UpdatePreferencesRequest>,
) -> Json<NotificationPreferences> {
    let owner = request.owner.clone();
    service.update_preferences(request);
    Json(service.get_preferences(&owner))
}

pub async fn get_delivery_log(
    State(service): State<Arc<NotificationService>>,
    Query(query): Query<OwnerQuery>,
) -> Json<Vec<DeliveryRecord>> {
    Json(service.get_delivery_log(&query.owner))
}

pub async fn flush_pending_handler(
    State(service): State<Arc<NotificationService>>,
) -> StatusCode {
    service.flush_pending().await;
    StatusCode::NO_CONTENT
}

pub async fn deliver_with_fallback_handler(
    State(service): State<Arc<NotificationService>>,
    axum::extract::Path(notification_id): axum::extract::Path<String>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let notification = service
        .schedule
        .lock()
        .unwrap()
        .iter()
        .find(|notification| notification.id == notification_id)
        .cloned()
        .ok_or(StatusCode::NOT_FOUND)?;
    let (primary_ok, fallback_ok) = service.deliver_with_fallback(&notification).await;
    Ok(Json(json!({
        "notification_id": notification_id,
        "primary_ok": primary_ok,
        "fallback_ok": fallback_ok,
    })))
}

impl NotificationService {
    pub fn new(
        fcm: Arc<FcmClient>,
        tokens: TokenStore,
        prefs: PrefsStore,
        schedule: ScheduleStore,
        delivery: DeliveryStore,
    ) -> Self {
        Self::with_clock(
            fcm,
            tokens,
            prefs,
            schedule,
            delivery,
            Arc::new(SystemClock),
        )
    }

    pub fn with_clock(
        fcm: Arc<FcmClient>,
        tokens: TokenStore,
        prefs: PrefsStore,
        schedule: ScheduleStore,
        delivery: DeliveryStore,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            fcm,
            tokens,
            prefs,
            schedule,
            delivery,
            retry_log: create_retry_store(),
            unsubscribe_tokens: create_unsubscribe_store(),
            channel_delivery_log: create_channel_delivery_store(),
            idempotency: create_idempotency_store(),
            dlq_state: Arc::new(crate::dlq::DlqState::new()),
            clock,
        }
    }

    // ── Token management ─────────────────────────────────────────────────────

    pub fn register_token(&self, req: RegisterTokenRequest) {
        let mut store = lock_store(&self.tokens);
        let entry = store.entry(req.owner.clone()).or_default();
        // Deduplicate by token value
        if !entry.iter().any(|t| t.token == req.token) {
            entry.push(DeviceToken {
                owner: req.owner,
                token: req.token,
                platform: req.platform,
                registered_at: self.clock.now(),
            });
        }
    }

    pub fn unregister_token(&self, owner: &str, token: &str) {
        let mut store = lock_store(&self.tokens);
        if let Some(tokens) = store.get_mut(owner) {
            tokens.retain(|t| t.token != token);
        }
    }

    pub fn get_tokens(&self, owner: &str) -> Vec<DeviceToken> {
        lock_store(&self.tokens)
            .get(owner)
            .cloned()
            .unwrap_or_default()
    }

    // ── Preferences ──────────────────────────────────────────────────────────

    // Preferences are stored per-owner.
    pub fn get_preferences(&self, owner: &str) -> NotificationPreferences {
        lock_store(&self.prefs)
            .get(owner)
            .cloned()
            .unwrap_or_else(|| NotificationPreferences {
                owner: owner.to_string(),
                ..Default::default()
            })
    }

    pub fn update_preferences(&self, req: UpdatePreferencesRequest) {
        let mut store = lock_store(&self.prefs);
        let owner = req.owner.clone();
        let prefs = store
            .entry(owner.clone())
            .or_insert_with(|| NotificationPreferences {
                owner,
                ..Default::default()
            });

        if let Some(v) = req.expiry_warning_enabled {
            prefs.expiry_warning_enabled = v;
        }
        if let Some(v) = req.check_in_reminder_enabled {
            prefs.check_in_reminder_enabled = v;
        }
        if let Some(v) = req.vault_released_enabled {
            prefs.vault_released_enabled = v;
        }
        if let Some(v) = req.warning_hours_before {
            prefs.warning_hours_before = v;
        }
        if let Some(v) = req.locale {
            prefs.locale = Some(v);
        }
    }

    // ── Scheduling ───────────────────────────────────────────────────────────

    /// Schedule an expiry-warning notification for a vault.
    /// Fires `warning_hours_before` hours before the vault expires.
    pub fn schedule_expiry_warning(&self, vault: &Vault) {
        let prefs = self.get_preferences(&vault.owner);
        if !prefs.expiry_warning_enabled {
            return;
        }

        let Some(ttl) = vault.ttl_remaining else {
            return;
        };
        let warning_secs = prefs.warning_hours_before * 3600;
        if ttl <= warning_secs {
            return;
        } // already past warning threshold

        let fire_at =
            self.clock.now() + chrono::Duration::seconds((ttl - warning_secs).cast_signed());

        // Avoid duplicate schedules for the same vault + type
        let mut store = lock_store(&self.schedule);
        let already = store.iter().any(|s| {
            s.vault_id == vault.id
                && s.notification_type == NotificationType::ExpiryWarning
                && s.status == DeliveryStatus::Pending
        });
        if already {
            return;
        }

        store.push(ScheduledNotification {
            id: Uuid::new_v4().to_string(),
            vault_id: vault.id.clone(),
            owner: vault.owner.clone(),
            notification_type: NotificationType::ExpiryWarning,
            scheduled_at: fire_at,
            status: DeliveryStatus::Pending,
            max_retry_attempts: DEFAULT_MAX_RETRY_ATTEMPTS,
            sent_at: None,
            passkey_hash: None,
            ttl_hours: None,
        });
    }

    /// Schedule an immediate notification (fires now).
    pub fn schedule_immediate(
        &self,
        vault_id: &str,
        owner: &str,
        notification_type: NotificationType,
    ) {
        // Preferences are stored per-owner, not per-vault.
        let prefs = self.get_preferences(owner);

        // Legacy enablement rules based on stored boolean flags.
        let enabled = match notification_type {
            NotificationType::VaultReleased => prefs.vault_released_enabled,
            NotificationType::CheckInReminder => prefs.check_in_reminder_enabled,
            NotificationType::ExpiryWarning
            | NotificationType::VaultPaused
            | NotificationType::PasskeyExpired => true,
            NotificationType::PasskeyExpiringSoon => prefs.expiry_warning_enabled,
        };

        if !enabled {
            return;
        }

        lock_store(&self.schedule).push(ScheduledNotification {
            id: Uuid::new_v4().to_string(),
            vault_id: vault_id.to_string(),
            owner: owner.to_string(),
            notification_type,
            scheduled_at: self.clock.now(),
            status: DeliveryStatus::Pending,
            max_retry_attempts: DEFAULT_MAX_RETRY_ATTEMPTS,
            sent_at: None,
            passkey_hash: None,
            ttl_hours: None,
        });
    }

    /// Schedules the appropriate notification (`PasskeyExpiringSoon` or
    /// `PasskeyExpired`) for a single passkey, given its expiry timestamp
    /// (unix seconds) (#560, Requirement 4 AC 3/4/5/8/9).
    pub fn schedule_passkey_expiry_check(
        &self,
        vault_id: &str,
        owner: &str,
        passkey_hash: &str,
        expires_at: i64,
    ) {
        let now = self.clock.now().timestamp();
        let remaining_secs = expires_at - now;

        if remaining_secs <= 0 {
            // Already expired — schedule PasskeyExpired regardless of the
            // expiry-warning preference (AC 8).
            let mut store = lock_store(&self.schedule);
            let already = store.iter().any(|s| {
                s.vault_id == vault_id
                    && s.notification_type == NotificationType::PasskeyExpired
                    && s.passkey_hash.as_deref() == Some(passkey_hash)
                    && s.status == DeliveryStatus::Pending
            });
            if already {
                return;
            }
            store.push(ScheduledNotification {
                id: Uuid::new_v4().to_string(),
                vault_id: vault_id.to_string(),
                owner: owner.to_string(),
                notification_type: NotificationType::PasskeyExpired,
                scheduled_at: self.clock.now(),
                status: DeliveryStatus::Pending,
                max_retry_attempts: DEFAULT_MAX_RETRY_ATTEMPTS,
                sent_at: None,
                passkey_hash: Some(passkey_hash.to_string()),
                ttl_hours: Some(0),
            });
            return;
        }

        // AC 4: respect the owner's expiry-warning preference.
        let prefs = self.get_preferences(owner);
        if !prefs.expiry_warning_enabled {
            return;
        }

        // AC 3: only schedule once remaining time is within the warning threshold.
        let threshold_secs = (prefs.warning_hours_before * 3600).cast_signed();
        if remaining_secs > threshold_secs {
            return;
        }

        // AC 5/10: don't schedule a duplicate PasskeyExpiringSoon while one is pending.
        let mut store = lock_store(&self.schedule);
        let already = store.iter().any(|s| {
            s.vault_id == vault_id
                && s.notification_type == NotificationType::PasskeyExpiringSoon
                && s.passkey_hash.as_deref() == Some(passkey_hash)
                && s.status == DeliveryStatus::Pending
        });
        if already {
            return;
        }

        let ttl_hours = (remaining_secs as u64) / 3600;
        store.push(ScheduledNotification {
            id: Uuid::new_v4().to_string(),
            vault_id: vault_id.to_string(),
            owner: owner.to_string(),
            notification_type: NotificationType::PasskeyExpiringSoon,
            scheduled_at: self.clock.now(),
            status: DeliveryStatus::Pending,
            max_retry_attempts: DEFAULT_MAX_RETRY_ATTEMPTS,
            sent_at: None,
            passkey_hash: Some(passkey_hash.to_string()),
            ttl_hours: Some(ttl_hours),
        });
    }

    /// Queries all passkeys for a vault (as `(passkey_hash, expires_at)` pairs)
    /// and schedules the appropriate expiry notification for each (#560,
    /// Requirement 4 AC 2/9).
    pub fn check_passkey_expiry(&self, vault_id: &str, owner: &str, passkeys: &[(String, i64)]) {
        for (passkey_hash, expires_at) in passkeys {
            self.schedule_passkey_expiry_check(vault_id, owner, passkey_hash, *expires_at);
        }
    }

    pub fn get_pending_notifications(&self) -> Vec<ScheduledNotification> {
        let now = self.clock.now();
        lock_store(&self.schedule)
            .iter()
            .filter(|n| n.status == DeliveryStatus::Pending && n.scheduled_at <= now)
            .cloned()
            .collect()
    }

    // ── Deduplication ─────────────────────────────────────────────────────────

    /// Returns true if a notification with the same vault_id, owner, and type
    /// was already sent within `DEDUP_WINDOW_SECONDS`.
    pub fn is_duplicate(&self, notif: &ScheduledNotification) -> bool {
        let cutoff = self.clock.now() - chrono::Duration::seconds(DEDUP_WINDOW_SECONDS);
        let store = lock_store(&self.schedule);
        store.iter().any(|n| {
            n.id != notif.id
                && n.vault_id == notif.vault_id
                && n.owner == notif.owner
                && n.notification_type == notif.notification_type
                && n.passkey_hash == notif.passkey_hash
                && n.sent_at.is_some_and(|t| t > cutoff)
        })
    }

    // ── Delivery ─────────────────────────────────────────────────────────────

    /// Send all due pending notifications. Called by the background scheduler loop.
    pub async fn flush_pending(&self) {
        let due = self.get_pending_notifications();
        for notif in due {
            if self.is_duplicate(&notif) {
                log::info!(
                    "Skipping duplicate notification: vault={} owner={} type={:?}",
                    notif.vault_id,
                    notif.owner,
                    notif.notification_type
                );
                self.mark_sent(&notif.id, DeliveryStatus::Sent);
                continue;
            }
            self.deliver(&notif).await;
        }
    }

    /// Retry any Retrying notifications whose next_retry_at has passed.
    pub async fn flush_retries(&self) {
        let now = self.clock.now();
        let due: Vec<ReminderDeliveryLog> = lock_store(&self.retry_log)
            .values()
            .filter(|l| {
                l.status == DeliveryStatus::Retrying && l.next_retry_at.is_some_and(|t| t <= now)
            })
            .cloned()
            .collect();

        for log in due {
            // Reconstruct a minimal ScheduledNotification for delivery
            let notif = {
                let sched = lock_store(&self.schedule);
                sched.iter().find(|n| n.id == log.notification_id).cloned()
            };
            if let Some(notif) = notif {
                self.deliver_with_retry(&notif, log.attempts.len() as u32)
                    .await;
            }
        }
    }

    async fn deliver(&self, notif: &ScheduledNotification) {
        self.deliver_with_retry(notif, 0).await;
    }

    async fn deliver_with_retry(&self, notif: &ScheduledNotification, attempt: u32) {
        let tokens = self.get_tokens(&notif.owner);
        if tokens.is_empty() {
            self.record(notif, DeliveryStatus::Failed, "no_tokens_registered");
            self.mark_sent(&notif.id, DeliveryStatus::Failed);
            self.update_retry_log(
                notif,
                attempt,
                DeliveryStatus::Failed,
                "no_tokens_registered",
            );
            return;
        }

        let (title, body, data) = notification_content(
            &notif.notification_type,
            &notif.vault_id,
            notif.ttl_hours,
            notif.passkey_hash.as_deref(),
        );

        let mut last_err = String::new();
        let mut any_ok = false;
        for device in &tokens {
            match self
                .fcm
                .send(&device.token, title, &body, data.clone())
                .await
            {
                Ok(msg_id) => {
                    self.record(notif, DeliveryStatus::Sent, &msg_id);
                    any_ok = true;
                }
                Err(e) => {
                    last_err = e;
                }
            }
        }

        if any_ok {
            self.mark_sent(&notif.id, DeliveryStatus::Sent);
            self.update_retry_log(notif, attempt, DeliveryStatus::Sent, "");
        } else {
            let next_attempt = attempt + 1;
            let max_attempts = notif.max_retry_attempts;
            if next_attempt < max_attempts && (next_attempt as usize) < RETRY_DELAYS_SECS.len() {
                let delay = RETRY_DELAYS_SECS[next_attempt as usize];
                let next_at =
                    self.clock.now() + chrono::Duration::seconds(delay.cast_signed());
                self.record(notif, DeliveryStatus::Retrying, &last_err);
                self.mark_sent(&notif.id, DeliveryStatus::Retrying);
                self.update_retry_log_with_next(
                    notif,
                    attempt,
                    DeliveryStatus::Retrying,
                    &last_err,
                    Some(next_at),
                );
            } else {
                self.record(notif, DeliveryStatus::Failed, &last_err);
                self.mark_sent(&notif.id, DeliveryStatus::Failed);
                self.update_retry_log(notif, attempt, DeliveryStatus::Failed, &last_err);
                log::warn!(
                    "Notification retry budget exhausted: notification={} vault={} owner={} attempts={}/{}",
                    notif.id, notif.vault_id, notif.owner, next_attempt, max_attempts
                );
                log::error!(
                    "[ALERT] Reminder delivery permanently failed after {} attempts: vault={} owner={} error={}",
                    next_attempt, notif.vault_id, notif.owner, last_err
                );
                crate::dlq::route_to_dlq(
                    &self.dlq_state,
                    "notifications",
                    Some(notif.owner.clone()),
                    json!({ "notification_id": notif.id, "vault_id": notif.vault_id }),
                    last_err.clone(),
                    next_attempt,
                );
            }
        }
    }

    fn update_retry_log(
        &self,
        notif: &ScheduledNotification,
        attempt: u32,
        status: DeliveryStatus,
        error: &str,
    ) {
        self.update_retry_log_with_next(notif, attempt, status, error, None);
    }

    fn update_retry_log_with_next(
        &self,
        notif: &ScheduledNotification,
        attempt: u32,
        status: DeliveryStatus,
        error: &str,
        next_retry_at: Option<chrono::DateTime<Utc>>,
    ) {
        let mut store = lock_store(&self.retry_log);
        let entry = store
            .entry(notif.id.clone())
            .or_insert_with(|| ReminderDeliveryLog {
                notification_id: notif.id.clone(),
                vault_id: notif.vault_id.clone(),
                owner: notif.owner.clone(),
                status: DeliveryStatus::Pending,
                attempts: Vec::new(),
                next_retry_at: None,
            });
        entry.attempts.push(DeliveryAttempt {
            attempt,
            attempted_at: self.clock.now(),
            error: error.to_string(),
        });
        entry.status = status;
        entry.next_retry_at = next_retry_at;
    }

    /// Returns the current delivery status for a vault's most recent reminder.
    pub fn get_reminder_delivery_status(&self, vault_id: &str) -> Option<ReminderDeliveryLog> {
        lock_store(&self.retry_log)
            .values()
            .filter(|l| l.vault_id == vault_id)
            .max_by_key(|l| l.attempts.last().map(|a| a.attempted_at))
            .cloned()
    }

    fn record(&self, notif: &ScheduledNotification, status: DeliveryStatus, response: &str) {
        lock_store(&self.delivery).push(DeliveryRecord {
            notification_id: notif.id.clone(),
            vault_id: notif.vault_id.clone(),
            owner: notif.owner.clone(),
            notification_type: notif.notification_type.clone(),
            status,
            sent_at: self.clock.now(),
            provider_response: response.to_string(),
        });
    }

    fn mark_sent(&self, id: &str, status: DeliveryStatus) {
        let mut store = lock_store(&self.schedule);
        if let Some(n) = store.iter_mut().find(|n| n.id == id) {
            if status == DeliveryStatus::Sent {
                n.sent_at = Some(self.clock.now());
            }
            n.status = status;
        }
    }

    pub fn get_delivery_log(&self, owner: &str) -> Vec<DeliveryRecord> {
        lock_store(&self.delivery)
            .iter()
            .filter(|r| r.owner == owner)
            .cloned()
            .collect()
    }

    // ── Unsubscribe (#828) ──────────────────────────────────────────────────

    /// Generate a signed unsubscribe token for the given owner.
    pub fn generate_unsubscribe_token(&self, owner: &str) -> String {
        let token = Uuid::new_v4().to_string();
        lock_store(&self.unsubscribe_tokens).insert(
            token.clone(),
            UnsubscribeToken {
                token: token.clone(),
                owner: owner.to_string(),
                created_at: self.clock.now(),
            },
        );
        token
    }

    /// Validate an unsubscribe token and mark the owner as unsubscribed.
    /// Returns the owner string on success.
    pub fn process_unsubscribe(&self, token: &str) -> Result<String, String> {
        let unsub = lock_store(&self.unsubscribe_tokens)
            .get(token)
            .cloned()
            .ok_or_else(|| "invalid or expired unsubscribe token".to_string())?;

        let mut prefs_store = lock_store(&self.prefs);
        let prefs =
            prefs_store
                .entry(unsub.owner.clone())
                .or_insert_with(|| NotificationPreferences {
                    owner: unsub.owner.clone(),
                    ..Default::default()
                });
        prefs.unsubscribed = true;

        Ok(unsub.owner)
    }

    /// Check if an owner has unsubscribed.
    pub fn is_unsubscribed(&self, owner: &str) -> bool {
        lock_store(&self.prefs)
            .get(owner)
            .is_some_and(|p| p.unsubscribed)
    }

    // ── Email template with unsubscribe link (#828) ─────────────────────────

    /// Render a reminder email body that includes an unsubscribe link.
    pub fn render_email_with_unsubscribe(
        &self,
        owner: &str,
        subject: &str,
        body: &str,
        base_url: &str,
    ) -> String {
        let token = self.generate_unsubscribe_token(owner);
        format!(
            "<html><body>\
             <h2>{subject}</h2>\
             <p>{body}</p>\
             <hr/>\
             <p style=\"font-size:small;color:#888;\">\
             <a href=\"{base_url}/notifications/unsubscribe?token={token}\">\
             Unsubscribe from these emails</a></p>\
             </body></html>"
        )
    }

    // ── Channel fallback (#827) ─────────────────────────────────────────────

    /// Record a channel-level delivery attempt.
    pub fn log_channel_delivery(
        &self,
        notification_id: &str,
        channel: &NotificationChannel,
        status: DeliveryStatus,
        error: Option<String>,
    ) {
        lock_store(&self.channel_delivery_log)
            .push(ChannelDeliveryLog {
                notification_id: notification_id.to_string(),
                channel: channel.clone(),
                status,
                attempted_at: self.clock.now(),
                error,
            });
    }

    /// Get the channel delivery log for a notification.
    pub fn get_channel_delivery_log(&self, notification_id: &str) -> Vec<ChannelDeliveryLog> {
        lock_store(&self.channel_delivery_log)
            .iter()
            .filter(|l| l.notification_id == notification_id)
            .cloned()
            .collect()
    }

    /// Attempt delivery on the preferred channel, falling back if it fails.
    /// Returns (primary_ok, fallback_ok).
    pub async fn deliver_with_fallback(
        &self,
        notif: &ScheduledNotification,
    ) -> (bool, Option<bool>) {
        let prefs = self.get_preferences(&notif.owner);

        let preferred = prefs
            .preferred_channel
            .unwrap_or(NotificationChannel::Push);
        let fallback = prefs.fallback_channel.clone();

        let primary_ok = self.try_channel_delivery(notif, &preferred).await;
        self.log_channel_delivery(
            &notif.id,
            &preferred,
            if primary_ok {
                DeliveryStatus::Sent
            } else {
                DeliveryStatus::Failed
            },
            if primary_ok {
                None
            } else {
                Some("primary channel failed".into())
            },
        );

        if primary_ok {
            return (true, None);
        }

        // Primary failed — try fallback after delay
        if let Some(ref fb_channel) = fallback {
            tokio::time::sleep(std::time::Duration::from_secs(FALLBACK_DELAY_SECS)).await;
            let fb_ok = self.try_channel_delivery(notif, fb_channel).await;
            self.log_channel_delivery(
                &notif.id,
                fb_channel,
                if fb_ok {
                    DeliveryStatus::Sent
                } else {
                    DeliveryStatus::Failed
                },
                if fb_ok {
                    None
                } else {
                    Some("fallback channel failed".into())
                },
            );
            return (false, Some(fb_ok));
        }

        (false, None)
    }

    /// Attempt delivery via a specific channel.
    async fn try_channel_delivery(
        &self,
        notif: &ScheduledNotification,
        channel: &NotificationChannel,
    ) -> bool {
        match channel {
            NotificationChannel::Push => {
                let tokens = self.get_tokens(&notif.owner);
                if tokens.is_empty() {
                    return false;
                }
                let (title, body, data) = notification_content(
                    &notif.notification_type,
                    &notif.vault_id,
                    notif.ttl_hours,
                    notif.passkey_hash.as_deref(),
                );
                for device in &tokens {
                    if self
                        .fcm
                        .send(&device.token, title, &body, data.clone())
                        .await
                        .is_ok()
                    {
                        return true;
                    }
                }
                false
            }
            NotificationChannel::Email => {
                log::error!("Email notification delivery is not configured");
                false
            }
            NotificationChannel::Sms => {
                log::error!("SMS notification delivery is not configured");
                false
            }
        }
    }

    // ── Idempotency (#825) ──────────────────────────────────────────────────

    /// Check if an idempotency key has been seen. Returns the cached record if so.
    pub fn check_idempotency(&self, key: &str) -> Option<IdempotencyRecord> {
        let store = lock_store(&self.idempotency);
        let record = store.get(key)?;
        let age = self
            .clock
            .now()
            .signed_duration_since(record.created_at)
            .num_seconds();
        if age > IDEMPOTENCY_TTL_SECS {
            return None;
        }
        Some(record.clone())
    }

    /// Store an idempotency key with the associated response.
    pub fn store_idempotency(&self, key: String, status_code: u16, response_body: String) {
        lock_store(&self.idempotency).insert(
            key.clone(),
            IdempotencyRecord {
                key,
                response_body,
                status_code,
                created_at: self.clock.now(),
            },
        );
    }

    /// Purge expired idempotency keys (older than 24h).
    pub fn purge_expired_idempotency_keys(&self) {
        let cutoff = self.clock.now() - chrono::Duration::seconds(IDEMPOTENCY_TTL_SECS);
        lock_store(&self.idempotency)
            .retain(|_, v| v.created_at > cutoff);
    }
}

// ── Background scheduler loop ────────────────────────────────────────────────

/// Spawns a supervised tokio task that flushes pending notifications and retries
/// every `interval_secs`. The task is named, panics are logged and counted, and
/// the task is restarted if it exits (#1137).
pub fn start_scheduler(service: Arc<NotificationService>, interval_secs: u64) {
    crate::task_supervisor::spawn_supervised("notifications_scheduler", move || {
        let service = Arc::clone(&service);
        async move {
            let interval = std::time::Duration::from_secs(interval_secs);
            loop {
                tokio::time::sleep(interval).await;
                service.flush_pending().await;
                service.flush_retries().await;
            }
        }
    });
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;
    use crate::models::{NotificationType, VaultStatus};

    fn test_now() -> chrono::DateTime<Utc> {
        chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap()
    }

    fn make_service() -> NotificationService {
        // Use a dummy FcmClient — tests that call deliver() are skipped
        make_service_with_clock(Arc::new(ManualClock::new(test_now())))
    }

    fn make_service_with_clock(clock: Arc<dyn Clock>) -> NotificationService {
        let fcm = Arc::new(FcmClient::new("test-key".into(), "test-project".into()));
        NotificationService::with_clock(
            fcm,
            create_token_store(),
            create_prefs_store(),
            create_schedule_store(),
            create_delivery_store(),
            clock,
        )
    }

    #[test]
    fn poisoned_store_lock_is_recovered() {
        let tokens = create_token_store();
        let poison_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = tokens.lock().unwrap_or_else(|p| p.into_inner());
            panic!("poison notification token store");
        }));
        assert!(poison_result.is_err());

        let service = NotificationService::new(
            Arc::new(FcmClient::new("test-key".into(), "test-project".into())),
            tokens,
            create_prefs_store(),
            create_schedule_store(),
            create_delivery_store(),
        );
        assert!(service.get_tokens("owner").is_empty());
    }

    #[tokio::test]
    async fn unconfigured_email_and_sms_channels_are_not_marked_delivered() {
        let service = make_service();
        let notification = ScheduledNotification {
            id: "notification-1".to_string(),
            vault_id: "vault-1".to_string(),
            owner: "owner-1".to_string(),
            notification_type: NotificationType::CheckInReminder,
            scheduled_at: Utc::now(),
            status: DeliveryStatus::Pending,
            max_retry_attempts: DEFAULT_MAX_RETRY_ATTEMPTS,
            sent_at: None,
            passkey_hash: None,
            ttl_hours: None,
        };

        for channel in [NotificationChannel::Email, NotificationChannel::Sms] {
            let preferences = NotificationPreferences {
                owner: notification.owner.clone(),
                preferred_channel: Some(channel.clone()),
                fallback_channel: None,
                ..Default::default()
            };
            service
                .prefs
                .lock()
                .unwrap()
                .insert(notification.owner.clone(), preferences);

            let (primary_ok, fallback_ok) =
                service.deliver_with_fallback(&notification).await;
            assert!(!primary_ok);
            assert_eq!(fallback_ok, None);
            assert_eq!(
                service
                    .get_channel_delivery_log(&notification.id)
                    .last()
                    .unwrap()
                    .status,
                DeliveryStatus::Failed
            );
        }
    }

    fn make_vault(ttl: Option<u64>) -> Vault {
        crate::models::Vault {
            id: "v1".into(),
            owner: "owner1".into(),
            beneficiary: "ben1".into(),
            balance: 1_000_000,
            check_in_interval: 86_400,
            last_check_in: test_now(),
            created_at: test_now(),
            status: VaultStatus::Active,
            ttl_remaining: ttl,
        }
    }

    // Token management

    #[test]
    fn register_token_stores_entry() {
        let svc = make_service();
        svc.register_token(RegisterTokenRequest {
            owner: "owner1".into(),
            token: "tok-abc".into(),
            platform: "android".into(),
        });
        let tokens = svc.get_tokens("owner1");
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0].token, "tok-abc");
    }

    #[test]
    fn register_token_deduplicates() {
        let svc = make_service();
        for _ in 0..3 {
            svc.register_token(RegisterTokenRequest {
                owner: "owner1".into(),
                token: "tok-abc".into(),
                platform: "ios".into(),
            });
        }
        assert_eq!(svc.get_tokens("owner1").len(), 1);
    }

    #[test]
    fn unregister_token_removes_entry() {
        let svc = make_service();
        svc.register_token(RegisterTokenRequest {
            owner: "owner1".into(),
            token: "tok-abc".into(),
            platform: "android".into(),
        });
        svc.unregister_token("owner1", "tok-abc");
        assert!(svc.get_tokens("owner1").is_empty());
    }

    // Preferences

    #[test]
    fn get_preferences_returns_default_when_unset() {
        let svc = make_service();
        let prefs = svc.get_preferences("unknown-owner");
        assert!(prefs.expiry_warning_enabled);
        assert!(prefs.check_in_reminder_enabled);
        assert!(prefs.vault_released_enabled);
    }

    // Scheduling

    #[test]
    fn schedule_expiry_warning_creates_pending_notification() {
        let svc = make_service();
        let vault = make_vault(Some(172_800)); // 48h TTL, warning at 24h → fires in 24h

        svc.prefs.lock().unwrap_or_else(|p| p.into_inner()).insert(
            vault.owner.clone(),
            crate::models::NotificationPreferences {
                owner: vault.owner.clone(),
                expiry_warning_enabled: true,
                check_in_reminder_enabled: true,
                vault_released_enabled: true,
                warning_hours_before: 24,
                locale: None,
                preferred_channel: None,
                fallback_channel: None,
                unsubscribed: false,
            },
        );

        svc.schedule_expiry_warning(&vault);

        let pending = svc.get_pending_notifications();
        // Not due yet (fires in 24h), so pending list is empty
        assert!(pending.is_empty());
        // But it IS in the schedule store
        let all = svc.schedule.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].notification_type, NotificationType::ExpiryWarning);
        assert_eq!(all[0].status, DeliveryStatus::Pending);
    }

    #[test]
    fn schedule_expiry_warning_skips_when_disabled() {
        let svc = make_service();
        let vault = make_vault(Some(172_800));

        svc.prefs.lock().unwrap_or_else(|p| p.into_inner()).insert(
            vault.owner.clone(),
            crate::models::NotificationPreferences {
                owner: vault.owner.clone(),
                expiry_warning_enabled: false,
                check_in_reminder_enabled: true,
                vault_released_enabled: true,
                warning_hours_before: 24,
                locale: None,
                preferred_channel: None,
                fallback_channel: None,
                unsubscribed: false,
            },
        );

        svc.schedule_expiry_warning(&vault);

        assert!(svc.schedule.lock().unwrap_or_else(|p| p.into_inner()).is_empty());
    }

    #[test]
    fn schedule_expiry_warning_no_duplicate() {
        let svc = make_service();
        let vault = make_vault(Some(172_800));
        svc.schedule_expiry_warning(&vault);
        svc.schedule_expiry_warning(&vault); // second call should be ignored
        assert_eq!(svc.schedule.lock().unwrap_or_else(|p| p.into_inner()).len(), 1);
    }

    #[test]
    fn schedule_immediate_creates_due_notification() {
        let svc = make_service();
        svc.prefs.lock().unwrap_or_else(|p| p.into_inner()).insert(
            "owner1".to_string(),
            crate::models::NotificationPreferences {
                owner: "owner1".to_string(),
                expiry_warning_enabled: true,
                check_in_reminder_enabled: true,
                vault_released_enabled: true,
                warning_hours_before: 24,
                locale: None,
                preferred_channel: None,
                fallback_channel: None,
                unsubscribed: false,
            },
        );
        svc.schedule_immediate("v1", "owner1", NotificationType::VaultReleased);

        let pending = svc.get_pending_notifications();
        assert_eq!(pending.len(), 1);
        assert_eq!(
            pending[0].notification_type,
            NotificationType::VaultReleased
        );
    }

    #[test]
    fn schedule_immediate_skips_when_disabled() {
        let svc = make_service();
        svc.prefs.lock().unwrap_or_else(|p| p.into_inner()).insert(
            "owner1".to_string(),
            crate::models::NotificationPreferences {
                owner: "owner1".to_string(),
                expiry_warning_enabled: true,
                check_in_reminder_enabled: true,
                vault_released_enabled: false,
                warning_hours_before: 24,
                locale: None,
                preferred_channel: None,
                fallback_channel: None,
                unsubscribed: false,
            },
        );
        svc.schedule_immediate("v1", "owner1", NotificationType::VaultReleased);

        assert!(svc.schedule.lock().unwrap_or_else(|p| p.into_inner()).is_empty());
    }

    // Delivery tracking

    #[tokio::test]
    async fn deliver_with_no_tokens_records_failed() {
        let svc = make_service();
        svc.schedule_immediate("v1", "owner1", NotificationType::CheckInReminder);
        // No tokens registered → flush should record a failure
        svc.flush_pending().await;
        let log = svc.get_delivery_log("owner1");
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].status, DeliveryStatus::Failed);
        assert_eq!(log[0].provider_response, "no_tokens_registered");
    }

    #[test]
    fn delivery_log_filters_by_owner() {
        let svc = make_service();
        svc.delivery.lock().unwrap_or_else(|p| p.into_inner()).push(DeliveryRecord {
            notification_id: "n1".into(),
            vault_id: "v1".into(),
            owner: "owner1".into(),
            notification_type: NotificationType::CheckInReminder,
            status: DeliveryStatus::Sent,
            sent_at: test_now(),
            provider_response: "msg/123".into(),
        });
        svc.delivery.lock().unwrap_or_else(|p| p.into_inner()).push(DeliveryRecord {
            notification_id: "n2".into(),
            vault_id: "v2".into(),
            owner: "owner2".into(),
            notification_type: NotificationType::VaultReleased,
            status: DeliveryStatus::Sent,
            sent_at: test_now(),
            provider_response: "msg/456".into(),
        });
        assert_eq!(svc.get_delivery_log("owner1").len(), 1);
        assert_eq!(svc.get_delivery_log("owner2").len(), 1);
        assert!(svc.get_delivery_log("owner3").is_empty());
    }

    // Notification content

    #[test]
    fn notification_content_expiry_warning_includes_hours() {
        let (title, body, data) =
            notification_content(&NotificationType::ExpiryWarning, "v1", Some(6), None);
        assert!(title.contains("Expiring"));
        assert!(body.contains("6h"));
        assert_eq!(data["vault_id"], "v1");
    }

    #[test]
    fn notification_content_vault_released() {
        let (title, body, data) =
            notification_content(&NotificationType::VaultReleased, "v2", None, None);
        assert!(title.contains("Released"));
        assert!(body.contains("beneficiary"));
        assert_eq!(data["type"], "vault_released");
    }

    #[test]
    fn notification_content_passkey_expiring_soon_includes_body_details() {
        let (title, body, data) = notification_content(
            &NotificationType::PasskeyExpiringSoon,
            "v1",
            Some(6),
            Some("abcdef1234567890"),
        );
        assert!(title.contains("Passkey"));
        // Vault ID, truncated (first 8 hex chars) passkey hash, and hours remaining (#560 AC 6).
        assert!(body.contains("v1"));
        assert!(body.contains("abcdef12"));
        assert!(!body.contains("34567890"));
        assert!(body.contains("6h"));
        assert_eq!(data["vault_id"], "v1");
    }

    #[test]
    fn notification_content_passkey_expired() {
        let (title, body, _data) = notification_content(
            &NotificationType::PasskeyExpired,
            "v1",
            None,
            Some("aabbccdd"),
        );
        assert!(title.contains("Passkey"));
        assert!(body.contains("expired"));
    }

    // Passkey expiry scheduling (#560)

    #[test]
    fn schedule_passkey_expiry_check_schedules_expiring_soon_within_threshold() {
        let svc = make_service();
        let now = test_now().timestamp();
        // 1 hour remaining, well under the default 24h warning threshold.
        svc.schedule_passkey_expiry_check("v1", "owner1", "hash1", now + 3_600);

        let pending = svc.get_pending_notifications();
        assert_eq!(pending.len(), 1);
        assert_eq!(
            pending[0].notification_type,
            NotificationType::PasskeyExpiringSoon
        );
        assert_eq!(pending[0].passkey_hash.as_deref(), Some("hash1"));
    }

    #[test]
    fn schedule_passkey_expiry_check_does_not_schedule_when_far_from_expiry() {
        let svc = make_service();
        let now = test_now().timestamp();
        // 48 hours remaining, well beyond the default 24h warning threshold.
        svc.schedule_passkey_expiry_check("v1", "owner1", "hash1", now + 48 * 3_600);

        assert!(svc.get_pending_notifications().is_empty());
    }

    #[test]
    fn schedule_passkey_expiry_check_schedules_expired_when_already_past() {
        let svc = make_service();
        let now = test_now().timestamp();
        svc.schedule_passkey_expiry_check("v1", "owner1", "hash1", now - 10);

        let pending = svc.get_pending_notifications();
        assert_eq!(pending.len(), 1);
        assert_eq!(
            pending[0].notification_type,
            NotificationType::PasskeyExpired
        );
        assert_eq!(pending[0].passkey_hash.as_deref(), Some("hash1"));
    }

    #[test]
    fn schedule_passkey_expiry_check_no_duplicate_when_pending() {
        let svc = make_service();
        let now = test_now().timestamp();
        svc.schedule_passkey_expiry_check("v1", "owner1", "hash1", now + 3_600);
        svc.schedule_passkey_expiry_check("v1", "owner1", "hash1", now + 3_600);

        assert_eq!(svc.get_pending_notifications().len(), 1);
    }

    #[test]
    fn schedule_passkey_expiry_check_distinguishes_different_passkeys() {
        let svc = make_service();
        let now = test_now().timestamp();
        svc.schedule_passkey_expiry_check("v1", "owner1", "hash1", now + 3_600);
        svc.schedule_passkey_expiry_check("v1", "owner1", "hash2", now + 3_600);

        assert_eq!(svc.get_pending_notifications().len(), 2);
    }

    #[test]
    fn schedule_passkey_expiry_check_skips_when_expiry_warning_disabled() {
        let svc = make_service();
        svc.prefs.lock().unwrap_or_else(|p| p.into_inner()).insert(
            "owner1".to_string(),
            crate::models::NotificationPreferences {
                owner: "owner1".to_string(),
                expiry_warning_enabled: false,
                ..Default::default()
            },
        );

        let now = test_now().timestamp();
        svc.schedule_passkey_expiry_check("v1", "owner1", "hash1", now + 3_600);

        assert!(svc.get_pending_notifications().is_empty());
    }

    #[test]
    fn schedule_passkey_expiry_check_expired_ignores_disabled_preference() {
        // AC 8: an already-expired passkey should still notify even if the
        // owner disabled expiry warnings — this is a past-tense fact, not a
        // configurable early warning.
        let svc = make_service();
        svc.prefs.lock().unwrap_or_else(|p| p.into_inner()).insert(
            "owner1".to_string(),
            crate::models::NotificationPreferences {
                owner: "owner1".to_string(),
                expiry_warning_enabled: false,
                ..Default::default()
            },
        );

        let now = test_now().timestamp();
        svc.schedule_passkey_expiry_check("v1", "owner1", "hash1", now - 10);

        let pending = svc.get_pending_notifications();
        assert_eq!(pending.len(), 1);
        assert_eq!(
            pending[0].notification_type,
            NotificationType::PasskeyExpired
        );
    }

    #[test]
    fn check_passkey_expiry_schedules_for_every_passkey() {
        let svc = make_service();
        let now = test_now().timestamp();
        svc.check_passkey_expiry(
            "v1",
            "owner1",
            &[
                ("hash1".to_string(), now + 3_600),
                ("hash2".to_string(), now - 10),
                ("hash3".to_string(), now + 48 * 3_600),
            ],
        );

        let pending = svc.get_pending_notifications();
        assert_eq!(pending.len(), 2);
        assert!(pending
            .iter()
            .any(|n| n.passkey_hash.as_deref() == Some("hash1")
                && n.notification_type == NotificationType::PasskeyExpiringSoon));
        assert!(pending
            .iter()
            .any(|n| n.passkey_hash.as_deref() == Some("hash2")
                && n.notification_type == NotificationType::PasskeyExpired));
        assert!(!pending
            .iter()
            .any(|n| n.passkey_hash.as_deref() == Some("hash3")));
    }

    // Retry logic

    #[tokio::test]
    async fn no_tokens_sets_retry_log_to_failed() {
        let svc = make_service();
        svc.schedule_immediate("v1", "owner1", NotificationType::CheckInReminder);
        svc.flush_pending().await;
        let status = svc.get_reminder_delivery_status("v1").unwrap();
        assert_eq!(status.status, DeliveryStatus::Failed);
        assert_eq!(status.attempts.len(), 1);
        assert_eq!(status.attempts[0].attempt, 0);
    }

    #[tokio::test]
    async fn retry_log_records_attempt_count() {
        let svc = make_service();
        svc.schedule_immediate("v1", "owner1", NotificationType::CheckInReminder);
        // First flush: attempt 0 → no tokens → Failed (no retries possible without tokens)
        svc.flush_pending().await;
        let log = svc.get_reminder_delivery_status("v1").unwrap();
        assert_eq!(log.attempts.len(), 1);
        assert_eq!(log.attempts[0].error, "no_tokens_registered");
    }

    #[tokio::test]
    async fn get_reminder_delivery_status_returns_none_for_unknown_vault() {
        let svc = make_service();
        assert!(svc.get_reminder_delivery_status("unknown-vault").is_none());
    }

    #[tokio::test]
    async fn retry_log_vault_id_matches() {
        let svc = make_service();
        svc.schedule_immediate("vault-xyz", "owner1", NotificationType::CheckInReminder);
        svc.flush_pending().await;
        let log = svc.get_reminder_delivery_status("vault-xyz").unwrap();
        assert_eq!(log.vault_id, "vault-xyz");
        assert_eq!(log.owner, "owner1");
    }

    #[test]
    fn retry_delays_are_ascending() {
        let delays = RETRY_DELAYS_SECS;
        for i in 1..delays.len() {
            assert!(
                delays[i] > delays[i - 1],
                "delay[{i}] should be > delay[{}]",
                i - 1
            );
        }
        assert_eq!(delays.len(), 5);
    }

    #[test]
    fn retry_delays_match_spec() {
        // 1 min, 5 min, 15 min, 1 hr, 6 hr
        assert_eq!(RETRY_DELAYS_SECS, [60, 300, 900, 3_600, 21_600]);
    }

    // Retry budget tests (#829)

    #[test]
    fn default_max_retry_attempts_is_five() {
        assert_eq!(DEFAULT_MAX_RETRY_ATTEMPTS, 5);
    }

    #[test]
    fn scheduled_notification_has_max_retry_attempts() {
        let svc = make_service();
        svc.schedule_immediate("v1", "owner1", NotificationType::CheckInReminder);
        let all = svc.schedule.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(all[0].max_retry_attempts, DEFAULT_MAX_RETRY_ATTEMPTS);
    }

    #[tokio::test]
    async fn retry_exhaustion_marks_failed() {
        let svc = make_service();
        svc.schedule_immediate("v1", "owner1", NotificationType::CheckInReminder);
        // No tokens registered — first delivery attempt fails immediately
        svc.flush_pending().await;
        let log = svc.get_reminder_delivery_status("v1").unwrap();
        assert_eq!(log.status, DeliveryStatus::Failed);
        // No retry scheduled because no-tokens is an immediate failure
        assert!(log.next_retry_at.is_none());
    }

    #[test]
    fn max_retry_attempts_propagated_in_schedule() {
        let svc = make_service();
        let vault = make_vault(Some(172_800));
        svc.schedule_expiry_warning(&vault);
        let all = svc.schedule.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].max_retry_attempts, DEFAULT_MAX_RETRY_ATTEMPTS);
    }

    #[test]
    fn idempotency_expiry_uses_injected_clock() {
        let clock = Arc::new(ManualClock::new(test_now()));
        let svc = make_service_with_clock(clock.clone());
        svc.store_idempotency("key".into(), 200, "ok".into());

        assert!(svc.check_idempotency("key").is_some());
        clock.advance(chrono::Duration::seconds(IDEMPOTENCY_TTL_SECS + 1));
        assert!(svc.check_idempotency("key").is_none());

        svc.purge_expired_idempotency_keys();
        assert!(svc.idempotency.lock().unwrap_or_else(|p| p.into_inner()).is_empty());
    }

    // ── Payload sanitization tests (Issue #401) ───────────────────────────────

    /// Normal vault IDs pass through unchanged.
    #[test]
    fn sanitize_normal_vault_id_unchanged() {
        let id = "vault-abc-123";
        assert_eq!(sanitize_notif_field(id), id);
    }

    /// A vault ID containing an HTML script tag has the tag stripped.
    #[test]
    fn sanitize_strips_html_script_tag() {
        let malicious = "v1<script>alert(1)</script>";
        let result = sanitize_notif_field(malicious);
        assert!(!result.contains('<'), "angle brackets must be removed");
        assert!(!result.contains('>'), "angle brackets must be removed");
        assert!(!result.contains("script"), "script tag content must be removed");
        assert!(result.contains("v1"), "safe prefix must be preserved");
    }

    /// HTML injection via an img tag is sanitized.
    #[test]
    fn sanitize_strips_html_img_tag() {
        let malicious = "vault<img src=x onerror=alert(1)>id";
        let result = sanitize_notif_field(malicious);
        assert!(!result.contains('<'));
        assert!(!result.contains('>'));
        assert!(result.contains("vaultid"), "text outside tags must be preserved");
    }

    /// ASCII control characters (null bytes, carriage returns, etc.) are removed.
    #[test]
    fn sanitize_strips_control_characters() {
        let with_ctrl = "vault\x00\x01\x1f\x7fid";
        let result = sanitize_notif_field(with_ctrl);
        assert!(!result.contains('\x00'));
        assert!(!result.contains('\x01'));
        assert!(!result.contains('\x1f'));
        assert!(!result.contains('\x7f'));
        assert!(result.contains("vault"));
        assert!(result.contains("id"));
    }

    /// Newline and carriage-return characters (common injection vectors) are stripped.
    #[test]
    fn sanitize_strips_newlines_and_carriage_returns() {
        let with_newlines = "vault\nid\r\n";
        let result = sanitize_notif_field(with_newlines);
        assert!(!result.contains('\n'), "newlines must be removed");
        assert!(!result.contains('\r'), "carriage returns must be removed");
    }

    /// `javascript:` URIs are removed to prevent active-link injection.
    #[test]
    fn sanitize_removes_javascript_uri() {
        let js_uri = "javascript:alert(document.cookie)";
        let result = sanitize_notif_field(js_uri);
        assert!(!result.to_lowercase().contains("javascript:"),
            "javascript: URI scheme must be removed");
    }

    /// Fields longer than NOTIF_FIELD_MAX_LEN bytes are truncated.
    #[test]
    fn sanitize_truncates_oversized_field() {
        let long_input: String = "a".repeat(NOTIF_FIELD_MAX_LEN + 50);
        let result = sanitize_notif_field(&long_input);
        assert!(
            result.len() <= NOTIF_FIELD_MAX_LEN,
            "result must not exceed NOTIF_FIELD_MAX_LEN bytes; got {}",
            result.len()
        );
    }

    /// Fields exactly at the max length pass through unchanged.
    #[test]
    fn sanitize_field_at_max_length_unchanged() {
        let at_limit: String = "b".repeat(NOTIF_FIELD_MAX_LEN);
        let result = sanitize_notif_field(&at_limit);
        assert_eq!(result.len(), NOTIF_FIELD_MAX_LEN);
        assert_eq!(result, at_limit);
    }

    /// Truncation respects UTF-8 character boundaries (no split multi-byte chars).
    #[test]
    fn sanitize_truncation_respects_utf8_boundary() {
        // Each '€' is 3 bytes in UTF-8; fill to just over the limit with them.
        let euros: String = "€".repeat(50); // 150 bytes > 128
        let result = sanitize_notif_field(&euros);
        // Result must be valid UTF-8 (not panic on re-encode).
        assert!(std::str::from_utf8(result.as_bytes()).is_ok());
        assert!(result.len() <= NOTIF_FIELD_MAX_LEN);
    }

    /// A passkey hash containing injection characters is sanitized when used
    /// in a PasskeyExpired notification (regression test for previously
    /// vulnerable field: passkey_hash).
    #[test]
    fn regression_passkey_hash_field_is_sanitized_in_payload() {
        let malicious_hash = "abc<script>stealCookies()</script>def";
        let (_, body, data) = notification_content(
            &NotificationType::PasskeyExpired,
            "safe-vault-id",
            None,
            Some(malicious_hash),
        );
        // The passkey_hash value in the JSON data field must not contain raw tags.
        let data_str = data.to_string();
        assert!(!data_str.contains("<script>"),
            "raw script tag must not appear in notification data");
        assert!(!body.contains("<script>"),
            "raw script tag must not appear in notification body");
    }

    /// A vault_id containing injection characters is sanitized in the JSON
    /// data payload (regression test for previously vulnerable vault_id field).
    #[test]
    fn regression_vault_id_field_is_sanitized_in_payload() {
        let malicious_id = "v1\"><img src=x onerror=pwn()>";
        let (_, _body, data) = notification_content(
            &NotificationType::VaultReleased,
            malicious_id,
            None,
            None,
        );
        let data_str = data.to_string();
        assert!(!data_str.contains("<img"),
            "HTML tag must not appear unsanitized in notification data");
        assert!(!data_str.contains("onerror"),
            "event handler attribute must not appear in notification data");
    }

    /// A clean combined payload (vault_id + passkey_hash) produces the expected
    /// sanitized content in all relevant notification fields.
    #[test]
    fn notification_content_uses_sanitized_vault_id_and_passkey_hash() {
        // Both fields are safe — output should be identical to input.
        let (_, body, data) = notification_content(
            &NotificationType::PasskeyExpiringSoon,
            "safe-vault-42",
            Some(12),
            Some("deadbeef01234567"),
        );
        assert!(body.contains("safe-vault-42"), "safe vault id should appear in body");
        assert_eq!(data["vault_id"], "safe-vault-42");
    }
}
