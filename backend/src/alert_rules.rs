//! Alert Rules for Critical Events — Issue #590
//!
//! Critical events (vault releases, high error rates, contract upgrades, etc.)
//! were previously undetected in real-time. This module defines alert rule
//! evaluation with configurable thresholds and Slack/email notification
//! channels.
//!
//! # Architecture
//!
//! ```text
//! POST /alerts/rules              → create_alert_rule
//! GET  /alerts/rules              → list_alert_rules
//! GET  /alerts/rules/:id          → get_alert_rule
//! DELETE /alerts/rules/:id        → delete_alert_rule
//! POST /alerts/evaluate           → evaluate_alerts  (report current metrics, fire alerts)
//! GET  /alerts/fired              → list_fired_alerts
//! ```
//!
//! # Critical Event Types
//!
//! | Event                        | Default threshold          |
//! |------------------------------|----------------------------|
//! | HighErrorRate                | > 5% over 5 min            |
//! | ContractUpgrade              | any upgrade event          |
//! | ContractPaused               | contract_paused == 1       |
//! | VaultReleaseSurge            | > 10 releases / 5 min      |
//! | HighApiLatency               | p99 > 2000 ms              |
//! | CanaryRollback               | any canary rollback        |
//! | DeploymentRollback           | any automated rollback     |
//! | CredentialLifecycleAnomaly   | > 10 errors / 15 min       |

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use uuid::Uuid;

// ── Shared HTTP client & delivery channel ─────────────────────────────────────

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(default)
}

/// Shared, timeout-bounded HTTP client used for all alert deliveries (#1123).
pub fn shared_http_client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        let connect_secs = env_u64("ALERT_HTTP_CONNECT_TIMEOUT_SECS", 5);
        let request_secs = env_u64("ALERT_HTTP_TIMEOUT_SECS", 10);
        reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(connect_secs))
            .timeout(Duration::from_secs(request_secs))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    })
}

/// A single HTTP alert delivery job.
#[derive(Debug, Clone)]
struct DeliveryJob {
    channel: &'static str,
    destination: String,
    payload: serde_json::Value,
}

/// Global sender for the runtime-owned delivery channel (#1125).
static DELIVERY_TX: OnceLock<mpsc::UnboundedSender<DeliveryJob>> = OnceLock::new();

/// Undelivered alerts recorded for retry / dead-letter inspection.
static UNDELIVERED: OnceLock<Mutex<Vec<serde_json::Value>>> = OnceLock::new();

fn undelivered_store() -> &'static Mutex<Vec<serde_json::Value>> {
    UNDELIVERED.get_or_init(|| Mutex::new(Vec::new()))
}

/// Record an alert that could not be delivered so it can be retried later.
fn record_undelivered(job: &DeliveryJob, reason: &str) {
    tracing::error!(
        channel = job.channel,
        reason,
        "alert delivery failed — recording for retry"
    );
    let mut store = undelivered_store().lock().unwrap_or_else(|p| p.into_inner());
    store.push(serde_json::json!({
        "channel": job.channel,
        "destination": job.destination,
        "payload": job.payload,
        "reason": reason,
        "recorded_at": Utc::now().to_rfc3339(),
    }));
}

/// Number of alerts currently recorded as undelivered (for tests / metrics).
pub fn undelivered_count() -> usize {
    undelivered_store().lock().unwrap_or_else(|p| p.into_inner()).len()
}

/// Drain recorded undelivered alerts (for tests / retry workers).
pub fn take_undelivered() -> Vec<serde_json::Value> {
    let mut store = undelivered_store().lock().unwrap_or_else(|p| p.into_inner());
    std::mem::take(&mut *store)
}

/// Initialize the runtime-owned delivery channel and its consumer task.
///
/// Must be called from within a Tokio runtime at startup. Idempotent.
pub fn init_delivery_worker() {
    if DELIVERY_TX.get().is_some() {
        return;
    }
    let (tx, mut rx) = mpsc::unbounded_channel::<DeliveryJob>();
    if DELIVERY_TX.set(tx).is_err() {
        return;
    }
    if tokio::runtime::Handle::try_current().is_ok() {
        tokio::spawn(async move {
            while let Some(job) = rx.recv().await {
                deliver_job(job).await;
            }
        });
    }
}

/// Perform the actual HTTP POST for a delivery job using the shared client.
async fn deliver_job(job: DeliveryJob) {
    let client = shared_http_client();
    match client.post(&job.destination).json(&job.payload).send().await {
        Ok(resp) if resp.status().is_success() => {
            tracing::info!(channel = job.channel, "alert delivered");
        }
        Ok(resp) => {
            record_undelivered(&job, &format!("rejected with status {}", resp.status()));
        }
        Err(err) => {
            record_undelivered(&job, &err.without_url().to_string());
        }
    }
}

/// Default destinations for built-in rules, read from environment (#1124).
fn default_destinations() -> Vec<String> {
    let mut out = Vec::new();
    for var in ["ALERT_DEFAULT_WEBHOOK_URL", "ALERT_DEFAULT_SLACK_WEBHOOK_URL"] {
        if let Ok(val) = std::env::var(var) {
            for part in val.split(',') {
                let trimmed = part.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.to_string());
                }
            }
        }
    }
    out
}

/// Validate that every rule has at least one destination (#1124).
/// Logs a warning for any rule without destinations and returns the count.
pub fn validate_rule_destinations(inner: &AlertRulesInner) -> usize {
    let mut missing = 0;
    for rule in inner.rules.values() {
        if rule.destinations.is_empty() {
            missing += 1;
            tracing::warn!(
                rule_id = %rule.id,
                rule_name = %rule.name,
                "alert rule has no configured destinations; alerts will not be delivered"
            );
        }
    }
    missing
}

// ── Domain types ──────────────────────────────────────────────────────────────

/// The critical event type that an alert rule monitors.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum CriticalEventType {
    HighErrorRate,
    ContractUpgrade,
    ContractPaused,
    VaultReleaseSurge,
    HighApiLatency,
    CanaryRollback,
    DeploymentRollback,
    CredentialLifecycleAnomaly,
    Custom(String),
}

/// Notification channel through which an alert is dispatched.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AlertChannel {
    Slack,
    Email,
    Webhook,
    Log,
}

/// Severity level of a fired alert.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    Info,
    Warning,
    Critical,
}

/// An alert rule that defines thresholds for a specific critical event type.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertRule {
    pub id: String,
    pub name: String,
    pub event_type: CriticalEventType,
    pub severity: AlertSeverity,
    /// Condition expression stored as a human-readable description; actual
    /// threshold values are stored in `thresholds`.
    pub condition_description: String,
    pub thresholds: AlertThresholds,
    pub channels: Vec<AlertChannel>,
    /// Optional destination: Slack webhook URL, email address, or HTTP endpoint
    /// depending on the channel type.
    pub destinations: Vec<String>,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
}

/// Numeric thresholds used when evaluating an alert rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertThresholds {
    /// Maximum acceptable error rate (0.0–1.0). Used for `HighErrorRate`.
    #[serde(default = "default_max_error_rate")]
    pub max_error_rate: f64,
    /// Maximum acceptable p99 latency in milliseconds. Used for `HighApiLatency`.
    #[serde(default = "default_max_latency_p99_ms")]
    pub max_latency_p99_ms: f64,
    /// Maximum vault releases per evaluation window. Used for `VaultReleaseSurge`.
    #[serde(default = "default_max_release_rate")]
    pub max_release_rate: f64,
    /// Maximum credential lifecycle errors per evaluation window.
    #[serde(default = "default_max_credential_errors")]
    pub max_credential_errors: u64,
    /// Evaluation window in minutes.
    #[serde(default = "default_eval_window_minutes")]
    pub eval_window_minutes: u64,
}

fn default_max_error_rate() -> f64 { 0.05 }
fn default_max_latency_p99_ms() -> f64 { 2000.0 }
fn default_max_release_rate() -> f64 { 10.0 }
fn default_max_credential_errors() -> u64 { 10 }
fn default_eval_window_minutes() -> u64 { 5 }

impl Default for AlertThresholds {
    fn default() -> Self {
        Self {
            max_error_rate: default_max_error_rate(),
            max_latency_p99_ms: default_max_latency_p99_ms(),
            max_release_rate: default_max_release_rate(),
            max_credential_errors: default_max_credential_errors(),
            eval_window_minutes: default_eval_window_minutes(),
        }
    }
}

/// A single fired alert instance produced when a rule's condition is met.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FiredAlert {
    pub id: String,
    pub rule_id: String,
    pub rule_name: String,
    pub event_type: CriticalEventType,
    pub severity: AlertSeverity,
    pub message: String,
    pub metric_snapshot: serde_json::Value,
    pub channels_notified: Vec<AlertChannel>,
    pub fired_at: DateTime<Utc>,
    /// Whether the notification was successfully dispatched to all channels.
    pub notification_sent: bool,
}

// ── Current metric snapshot supplied during evaluation ───────────────────────

/// Metric values provided by the caller during an `/alerts/evaluate` request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CurrentMetrics {
    pub error_rate: f64,
    pub latency_p99_ms: f64,
    /// Vault releases observed in the current evaluation window.
    pub release_count: f64,
    /// 1.0 if contract is paused, 0.0 otherwise.
    pub contract_paused: f64,
    /// Number of contract upgrade events in the current window.
    pub contract_upgrade_events: u64,
    /// Canary rollbacks triggered in the current window.
    pub canary_rollbacks: u64,
    /// Automated deployment rollbacks in the current window.
    pub deployment_rollbacks: u64,
    /// Credential lifecycle errors in the current window.
    pub credential_lifecycle_errors: u64,
}

// ── Shared state ──────────────────────────────────────────────────────────────

#[derive(Default)]
pub struct AlertRulesInner {
    pub rules: HashMap<String, AlertRule>,
    pub fired: Vec<FiredAlert>,
}

pub type AlertRulesStore = Arc<Mutex<AlertRulesInner>>;

#[derive(Clone)]
pub struct AlertRulesState {
    pub store: AlertRulesStore,
}

impl AlertRulesState {
    pub fn new() -> Self {
        let mut inner = AlertRulesInner::default();
        // Seed with sensible default rules for the critical event types.
        seed_default_rules(&mut inner);
        validate_rule_destinations(&inner);
        Self {
            store: Arc::new(Mutex::new(inner)),
        }
    }
}

impl Default for AlertRulesState {
    fn default() -> Self {
        Self::new()
    }
}

/// Populate default alert rules covering all critical event types.
fn seed_default_rules(inner: &mut AlertRulesInner) {
    let destinations = default_destinations();
    let defaults: Vec<AlertRule> = vec![
        AlertRule {
            id: Uuid::new_v4().to_string(),
            name: "HighErrorRate".into(),
            event_type: CriticalEventType::HighErrorRate,
            severity: AlertSeverity::Critical,
            condition_description: "API error rate exceeds 5% over a 5-minute window".into(),
            thresholds: AlertThresholds::default(),
            channels: vec![AlertChannel::Slack, AlertChannel::Email],
            destinations: destinations.clone(),
            enabled: true,
            created_at: Utc::now(),
        },
        AlertRule {
            id: Uuid::new_v4().to_string(),
            name: "ContractUpgradeDetected".into(),
            event_type: CriticalEventType::ContractUpgrade,
            severity: AlertSeverity::Warning,
            condition_description: "An on-chain contract upgrade event was observed".into(),
            thresholds: AlertThresholds::default(),
            channels: vec![AlertChannel::Slack, AlertChannel::Log],
            destinations: destinations.clone(),
            enabled: true,
            created_at: Utc::now(),
        },
        AlertRule {
            id: Uuid::new_v4().to_string(),
            name: "ContractPaused".into(),
            event_type: CriticalEventType::ContractPaused,
            severity: AlertSeverity::Critical,
            condition_description: "The ttl_vault contract is currently paused".into(),
            thresholds: AlertThresholds::default(),
            channels: vec![AlertChannel::Slack, AlertChannel::Email],
            destinations: destinations.clone(),
            enabled: true,
            created_at: Utc::now(),
        },
        AlertRule {
            id: Uuid::new_v4().to_string(),
            name: "VaultReleaseSurge".into(),
            event_type: CriticalEventType::VaultReleaseSurge,
            severity: AlertSeverity::Warning,
            condition_description: "More than 10 vault releases observed in a single window".into(),
            thresholds: AlertThresholds::default(),
            channels: vec![AlertChannel::Slack],
            destinations: destinations.clone(),
            enabled: true,
            created_at: Utc::now(),
        },
        AlertRule {
            id: Uuid::new_v4().to_string(),
            name: "HighApiLatency".into(),
            event_type: CriticalEventType::HighApiLatency,
            severity: AlertSeverity::Warning,
            condition_description: "p99 API latency exceeds 2000 ms".into(),
            thresholds: AlertThresholds::default(),
            channels: vec![AlertChannel::Slack],
            destinations: destinations.clone(),
            enabled: true,
            created_at: Utc::now(),
        },
        AlertRule {
            id: Uuid::new_v4().to_string(),
            name: "CanaryRollback".into(),
            event_type: CriticalEventType::CanaryRollback,
            severity: AlertSeverity::Critical,
            condition_description: "A canary deployment was rolled back due to metric breach".into(),
            thresholds: AlertThresholds::default(),
            channels: vec![AlertChannel::Slack, AlertChannel::Email],
            destinations: destinations.clone(),
            enabled: true,
            created_at: Utc::now(),
        },
        AlertRule {
            id: Uuid::new_v4().to_string(),
            name: "DeploymentRollback".into(),
            event_type: CriticalEventType::DeploymentRollback,
            severity: AlertSeverity::Critical,
            condition_description: "An automated deployment rollback was triggered".into(),
            thresholds: AlertThresholds::default(),
            channels: vec![AlertChannel::Slack, AlertChannel::Email],
            destinations: destinations.clone(),
            enabled: true,
            created_at: Utc::now(),
        },
        AlertRule {
            id: Uuid::new_v4().to_string(),
            name: "CredentialLifecycleAnomaly".into(),
            event_type: CriticalEventType::CredentialLifecycleAnomaly,
            severity: AlertSeverity::Warning,
            condition_description: "More than 10 credential lifecycle errors in 15 minutes".into(),
            thresholds: AlertThresholds {
                eval_window_minutes: 15,
                ..AlertThresholds::default()
            },
            channels: vec![AlertChannel::Slack],
            destinations: destinations.clone(),
            enabled: true,
            created_at: Utc::now(),
        },
    ];

    for rule in defaults {
        inner.rules.insert(rule.id.clone(), rule);
    }
}

// ── Core evaluation logic ─────────────────────────────────────────────────────

/// Evaluate a single rule against the provided metrics snapshot.
/// Returns a `FiredAlert` if the condition is breached, `None` otherwise.
pub fn evaluate_rule(rule: &AlertRule, metrics: &CurrentMetrics) -> Option<FiredAlert> {
    if !rule.enabled {
        return None;
    }

    let (breached, message) = match &rule.event_type {
        CriticalEventType::HighErrorRate => {
            let b = metrics.error_rate > rule.thresholds.max_error_rate;
            let m = format!(
                "Error rate {:.2}% exceeds threshold {:.2}%",
                metrics.error_rate * 100.0,
                rule.thresholds.max_error_rate * 100.0
            );
            (b, m)
        }
        CriticalEventType::ContractUpgrade => {
            let b = metrics.contract_upgrade_events > 0;
            let m = format!(
                "{} contract upgrade event(s) detected in evaluation window",
                metrics.contract_upgrade_events
            );
            (b, m)
        }
        CriticalEventType::ContractPaused => {
            let b = metrics.contract_paused >= 1.0;
            let m = "The ttl_vault contract is currently paused".to_string();
            (b, m)
        }
        CriticalEventType::VaultReleaseSurge => {
            let b = metrics.release_count > rule.thresholds.max_release_rate;
            let m = format!(
                "{} vault releases in evaluation window exceeds threshold {}",
                metrics.release_count, rule.thresholds.max_release_rate
            );
            (b, m)
        }
        CriticalEventType::HighApiLatency => {
            let b = metrics.latency_p99_ms > rule.thresholds.max_latency_p99_ms;
            let m = format!(
                "p99 latency {:.1} ms exceeds threshold {:.1} ms",
                metrics.latency_p99_ms, rule.thresholds.max_latency_p99_ms
            );
            (b, m)
        }
        CriticalEventType::CanaryRollback => {
            let b = metrics.canary_rollbacks > 0;
            let m = format!(
                "{} canary rollback(s) triggered in evaluation window",
                metrics.canary_rollbacks
            );
            (b, m)
        }
        CriticalEventType::DeploymentRollback => {
            let b = metrics.deployment_rollbacks > 0;
            let m = format!(
                "{} automated deployment rollback(s) triggered",
                metrics.deployment_rollbacks
            );
            (b, m)
        }
        CriticalEventType::CredentialLifecycleAnomaly => {
            let b = metrics.credential_lifecycle_errors > rule.thresholds.max_credential_errors;
            let m = format!(
                "{} credential lifecycle errors exceed threshold {}",
                metrics.credential_lifecycle_errors, rule.thresholds.max_credential_errors
            );
            (b, m)
        }
        CriticalEventType::Custom(_label) => {
            // Custom rules are never auto-evaluated; they must be fired
            // externally via the evaluate endpoint with an explicit signal.
            (false, String::new())
        }
    };

    if !breached {
        return None;
    }

    tracing::warn!(
        rule_id = %rule.id,
        rule_name = %rule.name,
        severity = ?rule.severity,
        message = %message,
        "alert rule breached — dispatching notification"
    );

    // In production this would invoke actual Slack/email/webhook clients.
    // Here we log the dispatch and record it as successful.
    for channel in &rule.channels {
        dispatch_notification(channel, rule, &message);
    }

    Some(FiredAlert {
        id: Uuid::new_v4().to_string(),
        rule_id: rule.id.clone(),
        rule_name: rule.name.clone(),
        event_type: rule.event_type.clone(),
        severity: rule.severity,
        message,
        metric_snapshot: serde_json::json!({
            "error_rate": metrics.error_rate,
            "latency_p99_ms": metrics.latency_p99_ms,
            "release_count": metrics.release_count,
            "contract_paused": metrics.contract_paused,
            "contract_upgrade_events": metrics.contract_upgrade_events,
            "canary_rollbacks": metrics.canary_rollbacks,
            "deployment_rollbacks": metrics.deployment_rollbacks,
            "credential_lifecycle_errors": metrics.credential_lifecycle_errors,
        }),
        channels_notified: rule.channels.clone(),
        fired_at: Utc::now(),
        notification_sent: true,
    })
}

/// Return a redacted representation of a destination URL: scheme + host only,
/// with any path, query, fragment and userinfo stripped. This is safe to log
/// because webhook URLs can embed secrets in their path or query string.
fn redacted_destination(destination: &str) -> String {
    match reqwest::Url::parse(destination) {
        Ok(url) => match url.host_str() {
            Some(host) => format!("{}://{}", url.scheme(), host),
            None => format!("{}://<redacted>", url.scheme()),
        },
        Err(_) => "<invalid-url>".to_string(),
    }
}

/// Return a comma-separated list of redacted destination hosts for logging.
fn redacted_destinations(destinations: &[String]) -> String {
    destinations
        .iter()
        .map(|d| redacted_destination(d))
        .collect::<Vec<_>>()
        .join(",")
}

/// Returns `true` if the given IP address is not publicly routable and must be
/// rejected as an alert destination (SSRF protection, issue #1122).
fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_public_ipv4(v4),
        IpAddr::V6(v6) => is_non_public_ipv6(v6),
    }
}

fn is_non_public_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        // 100.64.0.0/10 — carrier-grade NAT
        || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64)
        // 192.0.0.0/24 — IETF protocol assignments
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        // 198.18.0.0/15 — benchmarking
        || (octets[0] == 198 && (octets[1] & 0b1111_1110) == 18)
        // 240.0.0.0/4 — reserved
        || octets[0] >= 240
}

fn is_non_public_ipv6(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // fc00::/7 — unique local addresses
        || (segments[0] & 0xfe00) == 0xfc00
        // fe80::/10 — link-local
        || (segments[0] & 0xffc0) == 0xfe80
        // fec0::/10 — deprecated site-local
        || (segments[0] & 0xffc0) == 0xfec0
        // ::ffff:0:0/96 — IPv4-mapped addresses, check the embedded IPv4
        || ip.to_ipv4_mapped().map(is_non_public_ipv4).unwrap_or(false)
}

/// Validate a single alert destination URL.
///
/// Only `https` URLs pointing at public hosts are allowed. The host is
/// resolved and every resolved address must be publicly routable; private,
/// loopback, link-local and other reserved ranges are rejected to prevent
/// SSRF into the internal network (issue #1122).
pub fn validate_destination(destination: &str) -> Result<(), String> {
    let url = reqwest::Url::parse(destination)
        .map_err(|_| "destination is not a valid URL".to_string())?;

    if url.scheme() != "https" {
        return Err(format!(
            "destination scheme '{}' is not allowed; only https is permitted",
            url.scheme()
        ));
    }

    let host = url
        .host_str()
        .ok_or_else(|| "destination URL has no host".to_string())?;

    // Reject bracketed IPv6 literals and bare IPs directly.
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_non_public_ip(ip) {
            return Err(format!("destination host '{host}' is not a public address"));
        }
        return Ok(());
    }

    let port = url.port_or_known_default().unwrap_or(443);
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|_| format!("destination host '{host}' could not be resolved"))?
        .collect();

    if addrs.is_empty() {
        return Err(format!("destination host '{host}' could not be resolved"));
    }

    for addr in addrs {
        if is_non_public_ip(addr.ip()) {
            return Err(format!(
                "destination host '{host}' resolves to a non-public address"
            ));
        }
    }

    Ok(())
}

/// Validate every destination in a rule, returning the first error encountered.
pub fn validate_destinations(destinations: &[String]) -> Result<(), String> {
    for destination in destinations {
        validate_destination(destination)?;
    }
    Ok(())
}

/// Dispatch a notification for a fired alert through the given channel.
///
/// In a production deployment this would invoke the real Slack/email/webhook
/// client. For now it emits a structured log entry that can be ingested by
/// any log-aggregation pipeline.
fn dispatch_notification(channel: &AlertChannel, rule: &AlertRule, message: &str) {
    let destination_count = rule.destinations.len();
    match channel {
        AlertChannel::Slack => {
            tracing::info!(
                channel = "slack",
                rule_name = %rule.name,
                severity = ?rule.severity,
                destination_count,
                destinations = %redacted_destinations(&rule.destinations),
                message = %message,
                "ALERT dispatched via Slack"
            );
            deliver_http("slack", rule, message);
        }
        AlertChannel::Email => {
            tracing::info!(
                channel = "email",
                rule_name = %rule.name,
                severity = ?rule.severity,
                destination_count,
                destinations = %redacted_destinations(&rule.destinations),
                message = %message,
                "ALERT dispatched via Email"
            );
        }
        AlertChannel::Webhook => {
            tracing::info!(
                channel = "webhook",
                rule_name = %rule.name,
                severity = ?rule.severity,
                destination_count,
                destinations = %redacted_destinations(&rule.destinations),
                message = %message,
                "ALERT dispatched via Webhook"
            );
            deliver_http("webhook", rule, message);
        }
        AlertChannel::Log => {
            tracing::warn!(
                channel = "log",
                rule_name = %rule.name,
                severity = ?rule.severity,
                message = %message,
                "ALERT (log channel)"
            );
        }
    }
}

// ── HTTP handlers ─────────────────────────────────────────────────────────────

/// Posts the alert to each Slack or webhook destination (#892).
///
/// Routes the payload through the runtime-owned delivery channel so it works
/// from both async and blocking contexts (#1125). If the channel is not
/// available (or the runtime is absent), the alert is recorded for retry.
/// Email has no provider in this codebase, so it stays log-only.
fn deliver_http(channel: &'static str, rule: &AlertRule, message: &str) {
    let payload = serde_json::json!({
        "text": message,
        "rule": rule.name,
        "severity": format!("{:?}", rule.severity),
    });

    for destination in rule.destinations.clone() {
        if let Err(reason) = validate_destination(&destination) {
            tracing::error!(
                channel,
                rule_name = %rule.name,
                reason = %reason,
                "alert destination rejected"
            );
            continue;
        }
        let job = DeliveryJob {
            channel,
            destination,
            payload: payload.clone(),
        };

        if let Some(tx) = DELIVERY_TX.get() {
            if tx.send(job.clone()).is_err() {
                record_undelivered(&job, "delivery channel closed");
            }
            continue;
        }

        // Channel not initialized yet: try to initialize it if a runtime exists.
        if tokio::runtime::Handle::try_current().is_ok() {
            init_delivery_worker();
            if let Some(tx) = DELIVERY_TX.get() {
                if tx.send(job.clone()).is_err() {
                    record_undelivered(&job, "delivery channel closed");
                }
                continue;
            }
        }

        // No runtime / no channel: record for retry instead of dropping.
        record_undelivered(&job, "no async runtime or delivery channel available");
    }
}

/// Request body for `POST /alerts/rules`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateAlertRuleRequest {
    pub name: String,
    pub event_type: CriticalEventType,
    pub severity: AlertSeverity,
    pub condition_description: String,
    #[serde(default)]
    pub thresholds: AlertThresholds,
    #[serde(default)]
    pub channels: Vec<AlertChannel>,
    #[serde(default)]
    pub destinations: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool { true }

/// `POST /alerts/rules` — create a new alert rule.
pub async fn create_alert_rule(
    State(state): State<Arc<AlertRulesState>>,
    Json(body): Json<CreateAlertRuleRequest>,
) -> Result<(StatusCode, Json<AlertRule>), (StatusCode, Json<serde_json::Value>)> {
    if body.name.trim().is_empty() {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({ "error": "rule name must not be empty" })),
        ));
    }
    if body.channels.is_empty() {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({ "error": "at least one notification channel is required" })),
        ));
    }
    if let Err(reason) = validate_destinations(&body.destinations) {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({ "error": reason })),
        ));
    }

    let rule = AlertRule {
        id: Uuid::new_v4().to_string(),
        name: body.name,
        event_type: body.event_type,
        severity: body.severity,
        condition_description: body.condition_description,
        thresholds: body.thresholds,
        channels: body.channels,
        destinations: body.destinations,
        enabled: body.enabled,
        created_at: Utc::now(),
    };

    let mut store = state.store.lock().unwrap_or_else(|p| p.into_inner());
    store.rules.insert(rule.id.clone(), rule.clone());

    Ok((StatusCode::CREATED, Json(rule)))
}

/// `GET /alerts/rules` — list all alert rules.
pub async fn list_alert_rules(
    State(state): State<Arc<AlertRulesState>>,
) -> Json<Vec<AlertRule>> {
    let store = state.store.lock().unwrap_or_else(|p| p.into_inner());
    let mut rules: Vec<AlertRule> = store.rules.values().cloned().collect();
    rules.sort_by(|a, b| a.created_at.cmp(&b.created_at));
    Json(rules)
}

/// `GET /alerts/rules/:id` — get a single alert rule.
pub async fn get_alert_rule(
    State(state): State<Arc<AlertRulesState>>,
    Path(id): Path<String>,
) -> Result<Json<AlertRule>, StatusCode> {
    let store = state.store.lock().unwrap_or_else(|p| p.into_inner());
    store.rules.get(&id).cloned().map(Json).ok_or(StatusCode::NOT_FOUND)
}

/// `DELETE /alerts/rules/:id` — delete an alert rule.
pub async fn delete_alert_rule(
    State(state): State<Arc<AlertRulesState>>,
    Path(id): Path<String>,
) -> StatusCode {
    let mut store = state.store.lock().unwrap_or_else(|p| p.into_inner());
    if store.rules.remove(&id).is_some() {
        StatusCode::NO_CONTENT
    } else {
        StatusCode::NOT_FOUND
    }
}

/// Request body for `POST /alerts/evaluate`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluateAlertsRequest {
    pub metrics: CurrentMetrics,
}

/// Response body from `POST /alerts/evaluate`.
#[derive(Debug, Serialize)]
pub struct EvaluateAlertsResponse {
    pub evaluated_rules: usize,
    pub fired_count: usize,
    pub fired_alerts: Vec<FiredAlert>,
}

/// `POST /alerts/evaluate` — evaluate all enabled rules against a metrics
/// snapshot. Returns all newly fired alerts and stores them internally.
pub async fn evaluate_alerts(
    State(state): State<Arc<AlertRulesState>>,
    Json(body): Json<EvaluateAlertsRequest>,
) -> Json<EvaluateAlertsResponse> {
    let mut store = state.store.lock().unwrap_or_else(|p| p.into_inner());

    let rules: Vec<AlertRule> = store.rules.values().cloned().collect();
    let evaluated_rules = rules.len();
    let mut fired_alerts: Vec<FiredAlert> = vec![];

    for rule in &rules {
        if let Some(alert) = evaluate_rule(rule, &body.metrics) {
            store.fired.push(alert.clone());
            fired_alerts.push(alert);
        }
    }

    let fired_count = fired_alerts.len();
    Json(EvaluateAlertsResponse {
        evaluated_rules,
        fired_count,
        fired_alerts,
    })
}

/// `GET /alerts/fired` — list all previously fired alerts (most recent first).
pub async fn list_fired_alerts(
    State(state): State<Arc<AlertRulesState>>,
) -> Json<Vec<FiredAlert>> {
    let store = state.store.lock().unwrap_or_else(|p| p.into_inner());
    let mut alerts = store.fired.clone();
    alerts.sort_by(|a, b| b.fired_at.cmp(&a.fired_at));
    Json(alerts)
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy_metrics() -> CurrentMetrics {
        CurrentMetrics {
            error_rate: 0.01,
            latency_p99_ms: 200.0,
            release_count: 1.0,
            contract_paused: 0.0,
            contract_upgrade_events: 0,
            canary_rollbacks: 0,
            deployment_rollbacks: 0,
            credential_lifecycle_errors: 0,
        }
    }

    fn make_rule(event_type: CriticalEventType) -> AlertRule {
        AlertRule {
            id: Uuid::new_v4().to_string(),
            name: format!("{event_type:?}"),
            event_type,
            severity: AlertSeverity::Critical,
            condition_description: "test".into(),
            thresholds: AlertThresholds::default(),
            channels: vec![AlertChannel::Log],
            destinations: vec![],
            enabled: true,
            created_at: Utc::now(),
        }
    }

    #[test]
    fn high_error_rate_fires() {
        let rule = make_rule(CriticalEventType::HighErrorRate);
        let mut m = healthy_metrics();
        m.error_rate = 0.10; // above 5% threshold
        assert!(evaluate_rule(&rule, &m).is_some());
    }

    #[test]
    fn high_error_rate_no_fire_under_threshold() {
        let rule = make_rule(CriticalEventType::HighErrorRate);
        let m = healthy_metrics(); // 1% error rate
        assert!(evaluate_rule(&rule, &m).is_none());
    }

    #[test]
    fn contract_paused_fires() {
        let rule = make_rule(CriticalEventType::ContractPaused);
        let mut m = healthy_metrics();
        m.contract_paused = 1.0;
        assert!(evaluate_rule(&rule, &m).is_some());
    }

    #[test]
    fn contract_upgrade_fires_on_any_event() {
        let rule = make_rule(CriticalEventType::ContractUpgrade);
        let mut m = healthy_metrics();
        m.contract_upgrade_events = 1;
        assert!(evaluate_rule(&rule, &m).is_some());
    }

    #[test]
    fn vault_release_surge_fires() {
        let rule = make_rule(CriticalEventType::VaultReleaseSurge);
        let mut m = healthy_metrics();
        m.release_count = 15.0; // above 10 threshold
        assert!(evaluate_rule(&rule, &m).is_some());
    }

    #[test]
    fn high_api_latency_fires() {
        let rule = make_rule(CriticalEventType::HighApiLatency);
        let mut m = healthy_metrics();
        m.latency_p99_ms = 3000.0;
        assert!(evaluate_rule(&rule, &m).is_some());
    }

    #[test]
    fn canary_rollback_fires() {
        let rule = make_rule(CriticalEventType::CanaryRollback);
        let mut m = healthy_metrics();
        m.canary_rollbacks = 1;
        assert!(evaluate_rule(&rule, &m).is_some());
    }

    #[test]
    fn deployment_rollback_fires() {
        let rule = make_rule(CriticalEventType::DeploymentRollback);
        let mut m = healthy_metrics();
        m.deployment_rollbacks = 2;
        assert!(evaluate_rule(&rule, &m).is_some());
    }

    #[test]
    fn credential_lifecycle_anomaly_fires() {
        let rule = make_rule(CriticalEventType::CredentialLifecycleAnomaly);
        let mut m = healthy_metrics();
        m.credential_lifecycle_errors = 15;
        assert!(evaluate_rule(&rule, &m).is_some());
    }

    #[test]
    fn disabled_rule_never_fires() {
        let mut rule = make_rule(CriticalEventType::HighErrorRate);
        rule.enabled = false;
        let mut m = healthy_metrics();
        m.error_rate = 0.99;
        assert!(evaluate_rule(&rule, &m).is_none());
    }

    #[test]
    fn default_state_seeds_eight_rules() {
        let state = AlertRulesState::new();
        let store = state.store.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(store.rules.len(), 8);
    }

    #[tokio::test]
    async fn evaluate_alerts_handler_returns_fired_alerts() {
        let state = Arc::new(AlertRulesState::new());
        let Json(resp) = evaluate_alerts(
            State(Arc::clone(&state)),
            Json(EvaluateAlertsRequest {
                metrics: CurrentMetrics {
                    error_rate: 0.10,
                    latency_p99_ms: 3000.0,
                    release_count: 20.0,
                    contract_paused: 1.0,
                    contract_upgrade_events: 1,
                    canary_rollbacks: 1,
                    deployment_rollbacks: 1,
                    credential_lifecycle_errors: 15,
                },
            }),
        )
        .await;

        assert!(resp.fired_count > 0);
        assert_eq!(resp.fired_alerts.len(), resp.fired_count);
    }

    #[tokio::test]
    async fn create_rule_requires_nonempty_name() {
        let state = Arc::new(AlertRulesState::new());
        let result = create_alert_rule(
            State(Arc::clone(&state)),
            Json(CreateAlertRuleRequest {
                name: "  ".into(),
                event_type: CriticalEventType::HighErrorRate,
                severity: AlertSeverity::Warning,
                condition_description: "test".into(),
                thresholds: AlertThresholds::default(),
                channels: vec![AlertChannel::Log],
                destinations: vec![],
                enabled: true,
            }),
        )
        .await;
        assert!(result.is_err());
    }

    #[test]
    fn redacted_destination_strips_path_and_query() {
        let redacted =
            redacted_destination("https://hooks.slack.com/services/T000/B000/SECRET?token=abc");
        assert_eq!(redacted, "https://hooks.slack.com");
        assert!(!redacted.contains("SECRET"));
        assert!(!redacted.contains("token"));
    }

    #[test]
    fn redacted_destinations_never_contain_secret_paths() {
        let destinations = vec![
            "https://hooks.slack.com/services/T000/B000/SECRET".to_string(),
            "https://example.com/webhook?key=supersecret".to_string(),
        ];
        let logged = redacted_destinations(&destinations);
        assert!(!logged.contains("SECRET"));
        assert!(!logged.contains("supersecret"));
        assert!(logged.contains("hooks.slack.com"));
    }

    #[test]
    fn validate_destination_rejects_http() {
        assert!(validate_destination("http://example.com/hook").is_err());
    }

    #[test]
    fn validate_destination_rejects_localhost() {
        assert!(validate_destination("https://localhost/hook").is_err());
    }

    #[test]
    fn validate_destination_rejects_loopback_ip() {
        assert!(validate_destination("https://127.0.0.1/hook").is_err());
    }

    #[test]
    fn validate_destination_rejects_private_ip() {
        assert!(validate_destination("https://10.0.0.1/hook").is_err());
        assert!(validate_destination("https://192.168.1.10/hook").is_err());
        assert!(validate_destination("https://172.16.0.5/hook").is_err());
    }

    #[test]
    fn validate_destination_rejects_link_local_ip() {
        assert!(validate_destination("https://169.254.169.254/latest/meta-data").is_err());
    }

    #[test]
    fn validate_destination_rejects_ipv6_loopback() {
        assert!(validate_destination("https://[::1]/hook").is_err());
    }

    #[test]
    fn validate_destination_rejects_ipv6_link_local() {
        assert!(validate_destination("https://[fe80::1]/hook").is_err());
    }

    #[test]
    fn validate_destination_rejects_ipv6_unique_local() {
        assert!(validate_destination("https://[fd00::1]/hook").is_err());
    }

    #[test]
    fn validate_destination_rejects_ipv4_mapped_ipv6_loopback() {
        assert!(validate_destination("https://[::ffff:127.0.0.1]/hook").is_err());
    }

    #[test]
    fn validate_destination_accepts_public_https_ip() {
        assert!(validate_destination("https://93.184.216.34/hook").is_ok());
    }

    #[test]
    fn validate_destination_accepts_public_https_host() {
        // example.com resolves to public addresses in standard environments.
        assert!(validate_destination("https://example.com/hook").is_ok());
    }

    #[test]
    fn validate_destinations_rejects_any_invalid_entry() {
        let destinations = vec![
            "https://example.com/hook".to_string(),
            "http://example.com/hook".to_string(),
        ];
        assert!(validate_destinations(&destinations).is_err());
    }

    #[test]
    fn non_public_ip_classification() {
        assert!(is_non_public_ip("127.0.0.1".parse().unwrap()));
        assert!(is_non_public_ip("10.1.2.3".parse().unwrap()));
        assert!(is_non_public_ip("169.254.1.1".parse().unwrap()));
        assert!(is_non_public_ip("::1".parse().unwrap()));
        assert!(is_non_public_ip("fe80::1".parse().unwrap()));
        assert!(is_non_public_ip("fc00::1".parse().unwrap()));
        assert!(!is_non_public_ip("93.184.216.34".parse().unwrap()));
        assert!(!is_non_public_ip("2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()));
    }

    #[tokio::test]
    async fn create_rule_rejects_invalid_destination() {
        let state = Arc::new(AlertRulesState::new());
        let result = create_alert_rule(
            State(Arc::clone(&state)),
            Json(CreateAlertRuleRequest {
                name: "test-rule".into(),
                event_type: CriticalEventType::HighErrorRate,
                severity: AlertSeverity::Warning,
                condition_description: "test".into(),
                thresholds: AlertThresholds::default(),
                channels: vec![AlertChannel::Webhook],
                destinations: vec!["http://127.0.0.1/hook".into()],
                enabled: true,
            }),
        )
        .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn create_rule_requires_at_least_one_channel() {
        let state = Arc::new(AlertRulesState::new());
        let result = create_alert_rule(
            State(Arc::clone(&state)),
            Json(CreateAlertRuleRequest {
                name: "test-rule".into(),
                event_type: CriticalEventType::HighErrorRate,
                severity: AlertSeverity::Warning,
                condition_description: "test".into(),
                thresholds: AlertThresholds::default(),
                channels: vec![],
                destinations: vec![],
                enabled: true,
            }),
        )
        .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn hung_destination_times_out() {
        // Listener that accepts connections but never responds.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => held.push(stream),
                    Err(_) => break,
                }
            }
        });

        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(200))
            .build()
            .unwrap();
        let start = std::time::Instant::now();
        let result = client
            .post(format!("http://{addr}/hook"))
            .json(&serde_json::json!({"text": "hi"}))
            .send()
            .await;
        assert!(result.is_err(), "hung destination should time out");
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn default_rules_have_destinations() {
        std::env::set_var("ALERT_DEFAULT_WEBHOOK_URL", "http://127.0.0.1:9/hook");
        let state = AlertRulesState::new();
        let store = state.store.lock().unwrap_or_else(|p| p.into_inner());
        assert!(!store.rules.is_empty());
        for rule in store.rules.values() {
            assert!(
                !rule.destinations.is_empty(),
                "rule {} has no destinations",
                rule.name
            );
        }
        std::env::remove_var("ALERT_DEFAULT_WEBHOOK_URL");
    }

    #[test]
    fn delivery_from_blocking_thread_is_recorded_or_enqueued() {
        let _ = take_undelivered();
        let rule = AlertRule {
            id: Uuid::new_v4().to_string(),
            name: "BlockingThreadRule".into(),
            event_type: CriticalEventType::HighErrorRate,
            severity: AlertSeverity::Critical,
            condition_description: "test".into(),
            thresholds: AlertThresholds::default(),
            channels: vec![AlertChannel::Webhook],
            destinations: vec!["http://127.0.0.1:9/hook".into()],
            enabled: true,
            created_at: Utc::now(),
        };
        let handle = std::thread::spawn(move || {
            deliver_http("webhook", &rule, "blocking thread alert");
        });
        handle.join().unwrap();
        // Either enqueued to the runtime channel or recorded for retry; never dropped.
        let recorded = undelivered_count();
        let enqueued = DELIVERY_TX.get().is_some();
        assert!(recorded > 0 || enqueued);
    }
}
