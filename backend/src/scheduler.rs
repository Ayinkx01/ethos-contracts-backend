#![deny(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap
)]

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};

use crate::{db::Db, models::Frequency};

/// Unix seconds of the scheduler's most recent tick; `0` until the first tick.
/// `/ready` reads this to tell a live scheduler from a dead background task (#698).
static LAST_TICK_UNIX: AtomicI64 = AtomicI64::new(0);

/// Record that the scheduler loop is alive at `now`.
pub fn record_heartbeat(now: DateTime<Utc>) {
    LAST_TICK_UNIX.store(now.timestamp(), Ordering::Relaxed);
}

/// Unix seconds of the last recorded tick, or `0` if the scheduler has never ticked.
pub fn last_heartbeat() -> i64 {
    LAST_TICK_UNIX.load(Ordering::Relaxed)
}

/// Polls preferences every minute and fires reminders for vaults whose TTL
/// is within the user-configured window.
///
/// In production, replace `fetch_ttl_remaining` with a real Stellar RPC call
/// and `send_reminder` with actual email/SMS/push dispatch.
pub async fn run(db: Arc<Db>) {
    // Seed default secret rotation policies on startup.
    crate::secret_rotation::seed_default_policies(&db);

    let materialized_views =
        crate::materialized_views::MaterializedViewManager::new(Arc::clone(&db));

    let mut interval = tokio::time::interval(Duration::from_mins(1));
    // Track when we last ran the daily/hourly tasks.
    let mut last_daily_purge = chrono::DateTime::<Utc>::MIN_UTC;
    let mut last_rotation_check = chrono::DateTime::<Utc>::MIN_UTC;
    let mut last_encryption_backfill = chrono::DateTime::<Utc>::MIN_UTC;

    loop {
        interval.tick().await;
        let now = Utc::now();
        record_heartbeat(now);

        // 1) Existing reminder preferences scheduler.
        match db.all() {
            Ok(all_prefs) => {
                for prefs in all_prefs {
                    let ttl_hours = fetch_ttl_remaining(prefs.vault_id);
                    let window = prefs.hours_before_expiry;

                    let subscription = db.get_subscription(prefs.vault_id).ok().flatten();

                    use crate::models::SubscriptionFrequency;
                    let should_notify = if let Some(ref sub) = subscription {
                        match sub.frequency {
                            SubscriptionFrequency::Once => {
                                ttl_hours <= window && ttl_hours > window.saturating_sub(1)
                            }
                            SubscriptionFrequency::Daily => {
                                ttl_hours <= window && ttl_hours.is_multiple_of(24)
                            }
                            SubscriptionFrequency::Weekly => {
                                ttl_hours <= window && ttl_hours.is_multiple_of(24 * 7)
                            }
                            SubscriptionFrequency::Hourly => ttl_hours <= window,
                            SubscriptionFrequency::Monthly => {
                                ttl_hours <= window && ttl_hours.is_multiple_of(24 * 30)
                            }
                        }
                    } else {
                        match prefs.frequency {
                            Frequency::Once => {
                                ttl_hours <= window && ttl_hours > window.saturating_sub(1)
                            }
                            Frequency::Daily => ttl_hours <= window && ttl_hours.is_multiple_of(24),
                            Frequency::Weekly => {
                                ttl_hours <= window && ttl_hours.is_multiple_of(24 * 7)
                            }
                            Frequency::Hourly => ttl_hours <= window,
                            Frequency::Monthly => {
                                ttl_hours <= window && ttl_hours.is_multiple_of(24 * 30)
                            }
                        }
                    };

                    if should_notify {
                        for channel in &prefs.channels {
                            let deliver_on_channel = if let Some(ref sub) = subscription {
                                use crate::models::SubscriptionChannel;
                                match channel {
                                    crate::models::Channel::Email => {
                                        sub.channels.contains(&SubscriptionChannel::Email)
                                    }
                                    crate::models::Channel::Sms => {
                                        sub.channels.contains(&SubscriptionChannel::Sms)
                                    }
                                    crate::models::Channel::Push => false,
                                }
                            } else {
                                true
                            };

                            if deliver_on_channel {
                                send_reminder(prefs.vault_id, channel, ttl_hours);
                            }
                        }
                    }
                }
            }
            Err(e) => {
                tracing::error!(error = %e, "failed to fetch reminder preferences");
            }
        }

        // 2) TTL insurance scheduler.
        extend_ttl_for_inactive_owners(&db);

        // 3) Data retention purge (runs at most once every 24 hours).
        if now.signed_duration_since(last_daily_purge).num_hours() >= 24 {
            crate::retention::run_purge_scheduler(&db);
            last_daily_purge = now;
        }

        // 4) Secret rotation overdue check (runs at most once every hour).
        if now.signed_duration_since(last_rotation_check).num_minutes() >= 60 {
            crate::secret_rotation::run_rotation_scheduler(&db);
            last_rotation_check = now;
        }

        // 5) Encryption key rotation backfill (runs at most once every hour).
        if now.signed_duration_since(last_encryption_backfill).num_minutes() >= 60 {
            run_encryption_backfill_job().await;
            last_encryption_backfill = now;
        }

        // 6) Materialized view refresh. Each view tracks its own interval;
        //    refresh errors are returned here rather than swallowed so they
        //    are visible in logs, and failed views are retried next tick.
        if let Err(e) = materialized_views.refresh_due_views() {
            for failure in &e.failures {
                tracing::error!(
                    view = failure.view,
                    error = %failure.source,
                    "materialized view refresh failed"
                );
            }
        }
    }
}

// ── #390: Field Encryption Key Rotation Backfill Job ─────────────────────────

/// Run the periodic encryption key rotation backfill.
///
/// In a real deployment this would page through the tables listed in
/// `encryption::SENSITIVE_FIELDS`, decode each stored `EncryptedField`, and
/// feed them through `encryption::run_backfill`, persisting its cursor
/// between runs so an interruption resumes instead of rescanning from the
/// start. Reading and writing those columns as `EncryptedField` JSON is not
/// wired up yet (see `docs/encrypted-field-storage.md`), so this currently
/// runs the job over an empty record set purely to exercise the scheduling
/// path; `encryption::run_backfill_batch` and `encryption::run_backfill`
/// carry the real batching, rate-limiting, and resumability logic and are
/// covered directly by tests in `backend/src/encryption.rs`.
async fn run_encryption_backfill_job() {
    use crate::encryption::{BackfillCursor, FieldEncryptionEngine};

    let engine = match FieldEncryptionEngine::from_env() {
        Ok(engine) => engine,
        Err(e) => {
            tracing::error!(error = %e, "encryption_backfill: failed to load encryption engine");
            return;
        }
    };

    // No loader for stored plaintext rows is wired yet. Running over an empty
    // list would report a finished backfill that changed nothing (#888).
    let records: Vec<crate::encryption::BackfillRecord> = Vec::new();
    if records.is_empty() {
        tracing::warn!("encryption_backfill: no record source is configured, backfill not run");
        return;
    }
    let summary = crate::encryption::run_backfill(
        &engine,
        &records,
        BackfillCursor::default(),
        /* batch_size */ 200,
        Duration::from_secs(1),
        |batch| {
            tracing::debug!(
                updated = batch.updated.len(),
                skipped = batch.skipped_already_current,
                failed = batch.failed.len(),
                "encryption_backfill: batch processed"
            );
            // No records are persisted yet (see doc comment above).
            Ok::<(), std::convert::Infallible>(())
        },
    )
    .await;

    if let Some(error) = &summary.persist_error {
        tracing::error!(
            %error,
            cursor = summary.final_cursor.offset,
            "encryption_backfill: failed to persist batch; will resume from cursor"
        );
    }

    tracing::info!(
        updated = summary.total_updated,
        skipped = summary.total_skipped,
        failed = summary.total_failed,
        "encryption_backfill: job completed"
    );
}

fn extend_ttl_for_inactive_owners(db: &Arc<Db>) {
    let policies = match db.all_enabled_insurance_policies() {
        Ok(p) => p,
        Err(e) => {
            tracing::error!(error = %e, "failed to fetch insurance policies");
            return;
        }
    };

    let now = Utc::now();

    for policy in policies {
        if !policy.enabled {
            continue;
        }
        let owner_last_active = match db.get_owner_last_active_at(policy.vault_id) {
            Ok(v) => v,
            Err(e) => {
                tracing::error!(
                    vault_id = policy.vault_id,
                    error = %e,
                    "failed to fetch owner last active time"
                );
                continue;
            }
        };
        let Some(last_active) = owner_last_active else {
            continue;
        };

        let inactive_for = now.signed_duration_since(last_active).num_seconds();
        // `inactivity_threshold_seconds` is a `u64`; convert to `i64` fallibly
        // rather than wrapping silently when the threshold exceeds `i64::MAX`.
        let threshold = match i64::try_from(policy.inactivity_threshold_seconds) {
            Ok(v) => v,
            Err(_) => {
                tracing::warn!(
                    vault_id = policy.vault_id,
                    threshold = policy.inactivity_threshold_seconds,
                    "inactivity threshold exceeds i64::MAX; skipping policy"
                );
                continue;
            }
        };
        if inactive_for < threshold {
            continue;
        }

        tracing::info!(
            vault_id = policy.vault_id,
            extension_seconds = policy.extension_seconds,
            "TTL extended by insurance due to inactivity"
        );

        if let Err(e) = db.upsert_insurance_policy(&crate::models::TtlInsurancePolicy {
            vault_id: policy.vault_id,
            extension_seconds: policy.extension_seconds,
            inactivity_threshold_seconds: policy.inactivity_threshold_seconds,
            enabled: true,
            purchased_at: policy.purchased_at,
            last_extended_at: Some(now),
        }) {
            tracing::error!(
                vault_id = policy.vault_id,
                error = %e,
                "failed to update insurance policy after TTL extension"
            );
        }
    }
}

/// Stub: returns hours remaining until vault TTL expiry.
/// Replace with a Stellar RPC call to `get_ttl_remaining`.
fn fetch_ttl_remaining(_vault_id: u64) -> u32 {
    u32::MAX
}

/// Fallible conversion helper used by the scheduler when a `u64` value must be
/// narrowed into a `u32` (e.g. TTL hours reported by an RPC call).
#[allow(dead_code)]
fn u64_to_u32(value: u64) -> Result<u32, std::num::TryFromIntError> {
    u32::try_from(value)
}

/// Stub: dispatches a reminder via the given channel.
fn send_reminder(vault_id: u64, channel: &crate::models::Channel, hours_left: u32) {
    tracing::info!(vault_id, ?channel, hours_left, "sending reminder");
}

// ── #81: Backup Validation Job ───────────────────────────────────────────────

/// Run the periodic backup validation job.
///
/// In a real deployment this would retrieve backup snapshots from durable
/// storage and validate each one.  Here we log a scheduled-run notice and
/// simulate a trivial no-op validation so the job framework is exercised
/// without requiring an external storage integration.
fn run_backup_validation_job() {
    use crate::backup_validation::BackupValidator;
    use chrono::Utc;

    let job_id = uuid::Uuid::new_v4().to_string();
    let scheduled_at = Utc::now();

    tracing::info!(
        job_id = %job_id,
        scheduled_at = %scheduled_at,
        "backup validation job started"
    );

    // No backup storage is wired yet. An empty list must not report a passed
    // validation, so the job fails here (#889).
    let backups: Vec<(String, Vec<u8>)> = Vec::new();
    if backups.is_empty() {
        tracing::error!(job_id = %job_id, "backup validation failed: no backups found");
        return;
    }
    let results = BackupValidator::validate_all_backups(&backups);

    for result in &results {
        if result.valid {
            tracing::info!(
                backup_id = %result.backup_id,
                "backup validation passed"
            );
        } else {
            tracing::warn!(
                backup_id = %result.backup_id,
                error = ?result.error,
                "backup validation failed"
            );
        }
    }

    tracing::info!(
        job_id = %job_id,
        validated = results.len(),
        "backup validation job completed"
    );
}

// ── #83: Consistency Check Job ───────────────────────────────────────────────

/// Run the periodic data consistency verification job.
fn run_consistency_check(db: &Arc<Db>) {
    use crate::consistency::ConsistencyChecker;

    tracing::info!("consistency check job started");

    let report = ConsistencyChecker::run_all_checks(db);

    for issue in &report.issues {
        match issue.severity {
            crate::consistency::IssueSeverity::Critical => {
                tracing::error!(
                    check = %issue.check_name,
                    affected_rows = issue.affected_rows,
                    description = %issue.description,
                    "CRITICAL consistency issue detected"
                );
            }
            crate::consistency::IssueSeverity::Error => {
                tracing::error!(
                    check = %issue.check_name,
                    affected_rows = issue.affected_rows,
                    description = %issue.description,
                    "consistency error detected"
                );
            }
            crate::consistency::IssueSeverity::Warning => {
                tracing::warn!(
                    check = %issue.check_name,
                    affected_rows = issue.affected_rows,
                    description = %issue.description,
                    "consistency warning detected"
                );
            }
        }
    }

    tracing::info!(
        total_checks = report.total_checks,
        passed = report.passed_checks,
        failed = report.failed_checks,
        "consistency check job completed"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::Clock;

    #[test]
    fn heartbeat_records_timestamp() {
        let clock = Clock::fixed(Utc::now());
        record_heartbeat(clock.now());
        assert_eq!(last_heartbeat(), clock.now().timestamp());
    }

    #[test]
    fn u64_to_u32_rejects_overflow() {
        assert_eq!(u64_to_u32(42).unwrap(), 42);
        assert!(u64_to_u32(u64::from(u32::MAX) + 1).is_err());
    }
}
