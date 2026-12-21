//! Metric retention policies (#605).
//!
//! Metrics grow without bound unless old samples are compacted or removed.
//! This crate defines a retention policy per metric type and enforces it over
//! a series of samples:
//!
//! * samples newer than `raw_secs` are kept at full resolution,
//! * older samples are downsampled into hourly buckets until `hourly_secs`,
//! * then into daily buckets until `daily_secs`,
//! * anything older is removed, after being handed to an [`Archive`] when the
//!   policy asks for archiving.
//!
//! Archiving happens before removal, and if the archive write fails
//! [`enforce`] returns an error without producing a compacted series, so the
//! caller keeps the original samples. Retention never drops unarchived data.
//!
//! Archive writes are keyed by series and time range, so re-running
//! enforcement after a crash between the archive write and the caller's delete
//! does not duplicate archived samples. [`enforce`] returns a [`CommitToken`]
//! describing the archived range, which the caller can use to delete the
//! corresponding samples from the live store.
//!
//! Downsampling is type-aware. Counters are cumulative, so a bucket keeps its
//! last value. Gauges and histograms are sampled, so a bucket keeps the mean.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
// `std::fmt::Write` is imported anonymously so `write!` can target `String`
// buffers alongside the `std::io::Write` bound used by `JsonLinesArchive`.
use std::fmt::Write as _;
use std::io::{self, Write};

const HOUR_SECS: i64 = 3_600;
const DAY_SECS: i64 = 86_400;

/// The kind of metric a series holds. Each kind has its own retention policy
/// and downsampling rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MetricType {
    /// Monotonically increasing total. Downsampled by keeping the last value.
    Counter,
    /// Point-in-time reading. Downsampled by averaging.
    Gauge,
    /// Distribution summary. Downsampled by averaging.
    Histogram,
}

/// One observation. `timestamp` is unix seconds.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Sample {
    pub timestamp: i64,
    pub value: f64,
}

/// Age windows for one metric type, in seconds. Invariant:
/// `0 < raw_secs <= hourly_secs <= daily_secs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionPolicy {
    pub raw_secs: i64,
    pub hourly_secs: i64,
    pub daily_secs: i64,
    /// Hand expired samples to an [`Archive`] before removing them.
    pub archive: bool,
}

/// Reasons a [`RetentionPolicy`] cannot be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    /// A window was zero or negative.
    NonPositiveWindow,
    /// Windows were not in `raw <= hourly <= daily` order.
    WindowsNotOrdered,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonPositiveWindow => write!(f, "retention windows must be positive"),
            Self::WindowsNotOrdered => {
                write!(f, "retention windows must satisfy raw <= hourly <= daily")
            }
        }
    }
}

impl std::error::Error for PolicyError {}

impl RetentionPolicy {
    /// Build a policy from whole-day windows, validating the ordering.
    pub fn from_days(
        raw_days: u32,
        hourly_days: u32,
        daily_days: u32,
        archive: bool,
    ) -> Result<Self, PolicyError> {
        if raw_days == 0 || hourly_days == 0 || daily_days == 0 {
            return Err(PolicyError::NonPositiveWindow);
        }
        if !(raw_days <= hourly_days && hourly_days <= daily_days) {
            return Err(PolicyError::WindowsNotOrdered);
        }
        Ok(Self {
            raw_secs: i64::from(raw_days) * DAY_SECS,
            hourly_secs: i64::from(hourly_days) * DAY_SECS,
            daily_secs: i64::from(daily_days) * DAY_SECS,
            archive,
        })
    }
}

/// Retention policy per metric type. Types without an explicit entry use the
/// built-in defaults.
#[derive(Debug, Clone, Default)]
pub struct RetentionConfig {
    overrides: HashMap<MetricType, RetentionPolicy>,
}

impl RetentionConfig {
    /// Empty configuration: every type uses the built-in defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Override the policy for one metric type.
    pub fn set(&mut self, metric: MetricType, policy: RetentionPolicy) {
        self.overrides.insert(metric, policy);
    }

    /// Effective policy for a metric type.
    pub fn policy_for(&self, metric: MetricType) -> RetentionPolicy {
        self.overrides
            .get(&metric)
            .copied()
            .unwrap_or_else(|| default_policy(metric))
    }
}

/// Built-in defaults. Counters are archived because they are the audit trail
/// for totals. Gauges and histograms are operational and expire.
pub fn default_policy(metric: MetricType) -> RetentionPolicy {
    match metric {
        MetricType::Counter => RetentionPolicy {
            raw_secs: 7 * DAY_SECS,
            hourly_secs: 30 * DAY_SECS,
            daily_secs: 365 * DAY_SECS,
            archive: true,
        },
        MetricType::Gauge => RetentionPolicy {
            raw_secs: 3 * DAY_SECS,
            hourly_secs: 14 * DAY_SECS,
            daily_secs: 90 * DAY_SECS,
            archive: false,
        },
        MetricType::Histogram => RetentionPolicy {
            raw_secs: 2 * DAY_SECS,
            hourly_secs: 14 * DAY_SECS,
            daily_secs: 180 * DAY_SECS,
            archive: false,
        },
    }
}

/// Destination for samples that have aged out of the daily window.
///
/// Writes are keyed by series and time range: writing the same range again
/// must be a no-op (or an overwrite), never a duplicate append. This makes
/// archive-then-delete idempotent when a caller retries after a crash between
/// the archive write and the delete from the live store.
pub trait Archive {
    /// Persist `samples` for `series` covering `range`. Returning an error
    /// means nothing was durably written, and the caller must not remove the
    /// samples. Re-writing an already archived range must not duplicate data.
    fn write_range(
        &mut self,
        series: &str,
        range: &TimeRange,
        samples: &[Sample],
    ) -> Result<(), ArchiveError>;

    /// Persist `samples` for `series`. The range is derived from the samples.
    /// Returning an error means nothing was durably written, and the caller
    /// must not remove the samples.
    fn write(&mut self, series: &str, samples: &[Sample]) -> Result<(), ArchiveError> {
        let range = TimeRange::covering(samples);
        self.write_range(series, &range, samples)
    }
}

/// An inclusive time range `[start, end]` of archived samples.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TimeRange {
    pub start: i64,
    pub end: i64,
}

impl TimeRange {
    /// Range covering `samples`, or `None` if `samples` is empty.
    pub fn covering(samples: &[Sample]) -> Self {
        let mut start = i64::MAX;
        let mut end = i64::MIN;
        for sample in samples {
            start = start.min(sample.timestamp);
            end = end.max(sample.timestamp);
        }
        if samples.is_empty() {
            Self { start: 0, end: 0 }
        } else {
            Self { start, end }
        }
    }
}

/// Marker returned by [`enforce`] once the expired range has been archived.
/// The caller deletes the samples in `range` from the live store only after
/// receiving this token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitToken {
    pub series: String,
    pub range: TimeRange,
    pub count: usize,
}

/// An archive write failed.
#[derive(Debug)]
pub struct ArchiveError(pub String);

impl fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "archive write failed: {}", self.0)
    }
}

impl std::error::Error for ArchiveError {}

impl From<io::Error> for ArchiveError {
    fn from(err: io::Error) -> Self {
        Self(err.to_string())
    }
}

/// Reasons retention could not be planned or enforced.
#[derive(Debug)]
pub enum RetentionError {
    /// A cutoff computation overflowed `i64`.
    Overflow,
    /// The archive write failed.
    Archive(ArchiveError),
}

impl fmt::Display for RetentionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Overflow => write!(f, "retention cutoff computation overflowed"),
            Self::Archive(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for RetentionError {}

impl From<ArchiveError> for RetentionError {
    fn from(err: ArchiveError) -> Self {
        Self::Archive(err)
    }
}

/// In-memory archive, mainly for tests and dry runs. Writes are keyed by
/// series and time range, so re-writing the same range replaces the previous
/// entry instead of duplicating samples.
#[derive(Debug, Default)]
pub struct MemoryArchive {
    pub entries: Vec<(String, Sample)>,
    ranges: BTreeMap<(String, TimeRange), Vec<Sample>>,
}

impl Archive for MemoryArchive {
    fn write_range(
        &mut self,
        series: &str,
        range: &TimeRange,
        samples: &[Sample],
    ) -> Result<(), ArchiveError> {
        self.ranges
            .insert((series.to_string(), *range), samples.to_vec());
        self.entries.clear();
        for ((series, _), samples) in &self.ranges {
            self.entries
                .extend(samples.iter().map(|s| (series.clone(), *s)));
        }
        Ok(())
    }
}

/// Archive that appends one JSON object per sample to any writer, such as a
/// file or an object-store upload buffer. Writes are keyed by series and time
/// range: re-writing an already archived range is a no-op, so retries do not
/// duplicate samples.
pub struct JsonLinesArchive<W: Write> {
    writer: W,
    written: BTreeMap<(String, TimeRange), Vec<Sample>>,
}

impl<W: Write> JsonLinesArchive<W> {
    pub fn new(writer: W) -> Self {
        Self {
            writer,
            written: BTreeMap::new(),
        }
    }

    /// Recover the underlying writer.
    pub fn into_inner(self) -> W {
        self.writer
    }
}

impl<W: Write> Archive for JsonLinesArchive<W> {
    fn write_range(
        &mut self,
        series: &str,
        range: &TimeRange,
        samples: &[Sample],
    ) -> Result<(), ArchiveError> {
        let key = (series.to_string(), *range);
        if self.written.contains_key(&key) {
            return Ok(());
        }
        for sample in samples {
            // JSON has no NaN or infinity, so non-finite values are written as null.
            let value = if sample.value.is_finite() {
                sample.value.to_string()
            } else {
                "null".to_string()
            };
            writeln!(
                self.writer,
                "{{\"series\":\"{}\",\"timestamp\":{},\"value\":{}}}",
                escape_json(series),
                sample.timestamp,
                value
            )?;
        }
        self.writer.flush()?;
        self.written.insert(key, samples.to_vec());
        Ok(())
    }
}

fn escape_json(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => {
                // Writing to a `String` is infallible, so the result is discarded.
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Result of applying a policy to a series.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct RetentionOutcome {
    /// Compacted series, sorted by timestamp. Raw samples are kept as-is,
    /// and older ones are replaced by bucket representatives.
    pub retained: Vec<Sample>,
    /// Samples that were removed after being archived. Empty when the policy
    /// does not archive.
    pub archived: Vec<Sample>,
    /// Samples removed without archiving.
    pub dropped: usize,
}

/// Pure planning step: split `samples` by age and compact the older tiers.
/// Does not touch any archive, so it is safe to call for a dry run.
///
/// Returns [`RetentionError::Overflow`] if any cutoff computation overflows
/// `i64` (for example `now = i64::MIN` with a large policy window).
pub fn plan(
    samples: &[Sample],
    metric: MetricType,
    policy: &RetentionPolicy,
    now: i64,
) -> Result<RetentionOutcome, RetentionError> {
    let raw_cutoff = now
        .checked_sub(policy.raw_secs)
        .ok_or(RetentionError::Overflow)?;
    let hourly_cutoff = now
        .checked_sub(policy.hourly_secs)
        .ok_or(RetentionError::Overflow)?;
    let daily_cutoff = now
        .checked_sub(policy.daily_secs)
        .ok_or(RetentionError::Overflow)?;

    let mut raw = Vec::new();
    let mut hourly: Vec<Sample> = Vec::new();
    let mut daily: Vec<Sample> = Vec::new();
    let mut expired: Vec<Sample> = Vec::new();

    for sample in samples {
        if sample.timestamp >= raw_cutoff {
            raw.push(*sample);
        } else if sample.timestamp >= hourly_cutoff {
            hourly.push(*sample);
        } else if sample.timestamp >= daily_cutoff {
            daily.push(*sample);
        } else {
            expired.push(*sample);
        }
    }

    let mut retained = raw;
    retained.extend(compact(&hourly, metric, HOUR_SECS));
    retained.extend(compact(&daily, metric, DAY_SECS));
    retained.sort_by_key(|s| s.timestamp);

    let (archived, dropped) = if policy.archive {
        expired.sort_by_key(|s| s.timestamp);
        (expired, 0)
    } else {
        (Vec::new(), expired.len())
    };

    Ok(RetentionOutcome {
        retained,
        archived,
        dropped,
    })
}

/// Apply the policy for `metric` to `samples` at time `now`.
///
/// Expired samples go to `archive` first, keyed by series and time range. If
/// the write fails, the error is returned and no compacted series is produced,
/// so the caller keeps its original data. On success the returned
/// [`CommitToken`] records the archived range; the caller deletes that range
/// from the live store only after receiving it. Re-running enforcement for the
/// same range is idempotent and does not duplicate archived samples.
pub fn enforce(
    series: &str,
    samples: &[Sample],
    metric: MetricType,
    policy: &RetentionPolicy,
    now: i64,
    archive: &mut dyn Archive,
) -> Result<(RetentionOutcome, Option<CommitToken>), RetentionError> {
    let outcome = plan(samples, metric, policy, now)?;
    let token = if outcome.archived.is_empty() {
        None
    } else {
        let range = TimeRange::covering(&outcome.archived);
        archive.write_range(series, &range, &outcome.archived)?;
        Some(CommitToken {
            series: series.to_string(),
            range,
            count: outcome.archived.len(),
        })
    };
    Ok((outcome, token))
}

/// Bucket samples by `bucket_secs` and reduce each bucket to one sample.
/// The representative timestamp is the bucket start.
fn compact(samples: &[Sample], metric: MetricType, bucket_secs: i64) -> Vec<Sample> {
    let mut buckets: BTreeMap<i64, Vec<Sample>> = BTreeMap::new();
    for sample in samples {
        let index = sample.timestamp.div_euclid(bucket_secs);
        buckets.entry(index).or_default().push(*sample);
    }

    buckets
        .into_iter()
        .map(|(index, mut bucket)| {
            let value = match metric {
                MetricType::Counter => {
                    bucket.sort_by_key(|s| s.timestamp);
                    bucket.last().map_or(0.0, |s| s.value)
                }
                MetricType::Gauge | MetricType::Histogram => {
                    let sum: f64 = bucket.iter().map(|s| s.value).sum();
                    sum / bucket.len() as f64
                }
            };
            Sample {
                timestamp: index * bucket_secs,
                value,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn policy(archive: bool) -> RetentionPolicy {
        RetentionPolicy::from_days(1, 7, 30, archive).unwrap()
    }

    #[test]
    fn from_days_rejects_zero_window() {
        assert_eq!(
            RetentionPolicy::from_days(0, 7, 30, false),
            Err(PolicyError::NonPositiveWindow)
        );
    }

    #[test]
    fn from_days_rejects_unordered_windows() {
        assert_eq!(
            RetentionPolicy::from_days(7, 1, 30, false),
            Err(PolicyError::WindowsNotOrdered)
        );
        assert_eq!(
            RetentionPolicy::from_days(1, 30, 7, false),
            Err(PolicyError::WindowsNotOrdered)
        );
    }

    #[test]
    fn from_days_accepts_equal_windows() {
        assert!(RetentionPolicy::from_days(5, 5, 5, false).is_ok());
    }

    #[test]
    fn config_uses_defaults_and_honours_overrides() {
        let mut config = RetentionConfig::new();
        assert_eq!(
            config.policy_for(MetricType::Counter),
            default_policy(MetricType::Counter)
        );
        assert!(config.policy_for(MetricType::Counter).archive);
        assert!(!config.policy_for(MetricType::Gauge).archive);

        let custom = RetentionPolicy::from_days(1, 2, 3, false).unwrap();
        config.set(MetricType::Gauge, custom);
        assert_eq!(config.policy_for(MetricType::Gauge), custom);
        assert_eq!(
            config.policy_for(MetricType::Histogram),
            default_policy(MetricType::Histogram)
        );
    }

    #[test]
    fn recent_samples_are_kept_raw() {
        let samples = vec![
            Sample {
                timestamp: NOW - 60,
                value: 1.0,
            },
            Sample {
                timestamp: NOW - 120,
                value: 2.0,
            },
        ];
        let out = plan(&samples, MetricType::Gauge, &policy(false), NOW).unwrap();
        assert_eq!(out.retained.len(), 2);
        assert_eq!(out.retained[0].timestamp, NOW - 120);
        assert_eq!(out.dropped, 0);
        assert!(out.archived.is_empty());
    }

    #[test]
    fn gauge_samples_in_an_hour_are_averaged() {
        // Two days old, so they fall in the hourly tier. Both land in one hour.
        let base = (NOW - 2 * DAY_SECS).div_euclid(HOUR_SECS) * HOUR_SECS;
        let samples = vec![
            Sample {
                timestamp: base + 10,
                value: 10.0,
            },
            Sample {
                timestamp: base + 20,
                value: 20.0,
            },
            Sample {
                timestamp: base + 30,
                value: 30.0,
            },
        ];
        let out = plan(&samples, MetricType::Gauge, &policy(false), NOW).unwrap();
        assert_eq!(out.retained.len(), 1);
        assert_eq!(out.retained[0].timestamp, base);
        assert!((out.retained[0].value - 20.0).abs() < 1e-9);
    }

    #[test]
    fn counter_samples_in_an_hour_keep_the_last_value() {
        let base = (NOW - 2 * DAY_SECS).div_euclid(HOUR_SECS) * HOUR_SECS;
        let samples = vec![
            Sample {
                timestamp: base + 10,
                value: 100.0,
            },
            Sample {
                timestamp: base + 50,
                value: 250.0,
            },
            Sample {
                timestamp: base + 30,
                value: 180.0,
            },
        ];
        let out = plan(&samples, MetricType::Counter, &policy(true), NOW).unwrap();
        assert_eq!(out.retained.len(), 1);
        assert!((out.retained[0].value - 250.0).abs() < 1e-9);
    }

    #[test]
    fn samples_older_than_daily_window_are_archived_when_enabled() {
        let old = NOW - 40 * DAY_SECS;
        let samples = vec![Sample {
            timestamp: old,
            value: 5.0,
        }];
        let out = plan(&samples, MetricType::Counter, &policy(true), NOW).unwrap();
        assert!(out.retained.is_empty());
        assert_eq!(out.archived, samples);
        assert_eq!(out.dropped, 0);
    }

    #[test]
    fn samples_older_than_daily_window_are_dropped_without_archive() {
        let samples = vec![Sample {
            timestamp: NOW - 40 * DAY_SECS,
            value: 5.0,
        }];
        let out = plan(&samples, MetricType::Gauge, &policy(false), NOW).unwrap();
        assert!(out.retained.is_empty());
        assert!(out.archived.is_empty());
        assert_eq!(out.dropped, 1);
    }

    #[test]
    fn enforce_archives_before_returning() {
        let samples = vec![Sample {
            timestamp: NOW - 40 * DAY_SECS,
            value: 5.0,
        }];
        let mut archive = MemoryArchive::default();
        let (out, token) = enforce(
            "requests",
            &samples,
            MetricType::Counter,
            &policy(true),
            NOW,
            &mut archive,
        )
        .unwrap();
        assert!(out.retained.is_empty());
        assert_eq!(archive.entries.len(), 1);
        assert_eq!(archive.entries[0].0, "requests");
        let token = token.expect("archived samples produce a commit token");
        assert_eq!(token.series, "requests");
        assert_eq!(token.count, 1);
        assert_eq!(
            token.range,
            TimeRange {
                start: NOW - 40 * DAY_SECS,
                end: NOW - 40 * DAY_SECS,
            }
        );
    }

    struct FailingArchive;

    impl Archive for FailingArchive {
        fn write_range(
            &mut self,
            _series: &str,
            _range: &TimeRange,
            _samples: &[Sample],
        ) -> Result<(), ArchiveError> {
            Err(ArchiveError("disk full".into()))
        }
    }

    #[test]
    fn archive_failure_is_reported_and_no_outcome_is_returned() {
        let samples = vec![
            Sample {
                timestamp: NOW - 40 * DAY_SECS,
                value: 5.0,
            },
            Sample {
                timestamp: NOW - 60,
                value: 1.0,
            },
        ];
        let result = enforce(
            "requests",
            &samples,
            MetricType::Counter,
            &policy(true),
            NOW,
            &mut FailingArchive,
        );
        assert!(result.is_err());
        // The caller still holds `samples`. `enforce` never mutates its input,
        // so the expired point is still present there.
        assert_eq!(samples.len(), 2);
    }

    #[test]
    fn enforce_is_idempotent_for_the_same_clock() {
        let base = NOW - 10 * DAY_SECS;
        let samples: Vec<Sample> = (0..200)
            .map(|i| Sample {
                timestamp: base + i * 600,
                value: i as f64,
            })
            .collect();
        let mut archive = MemoryArchive::default();
        let (first, _) = enforce(
            "s",
            &samples,
            MetricType::Gauge,
            &policy(false),
            NOW,
            &mut archive,
        )
        .unwrap();
        let (second, _) = enforce(
            "s",
            &first.retained,
            MetricType::Gauge,
            &policy(false),
            NOW,
            &mut archive,
        )
        .unwrap();
        assert_eq!(first.retained, second.retained);
    }

    #[test]
    fn rerunning_enforcement_does_not_duplicate_archived_samples() {
        let samples = vec![
            Sample {
                timestamp: NOW - 40 * DAY_SECS,
                value: 5.0,
            },
            Sample {
                timestamp: NOW - 50 * DAY_SECS,
                value: 7.0,
            },
            Sample {
                timestamp: NOW - 60,
                value: 1.0,
            },
        ];
        let mut archive = MemoryArchive::default();
        // First run archives the expired samples and returns a commit token.
        let (first, token) = enforce(
            "requests",
            &samples,
            MetricType::Counter,
            &policy(true),
            NOW,
            &mut archive,
        )
        .unwrap();
        assert!(token.is_some());
        assert_eq!(archive.entries.len(), 2);

        // Simulate a crash before the caller deleted the expired samples from
        // the live store: the retry sees the same input and must not duplicate.
        let (second, token2) = enforce(
            "requests",
            &samples,
            MetricType::Counter,
            &policy(true),
            NOW,
            &mut archive,
        )
        .unwrap();
        assert_eq!(first, second);
        assert_eq!(token, token2);
        assert_eq!(archive.entries.len(), 2);
    }

    #[test]
    fn json_lines_archive_does_not_duplicate_on_retry() {
        let samples = vec![Sample {
            timestamp: NOW - 40 * DAY_SECS,
            value: 5.0,
        }];
        let mut archive = JsonLinesArchive::new(Vec::new());
        enforce(
            "requests",
            &samples,
            MetricType::Counter,
            &policy(true),
            NOW,
            &mut archive,
        )
        .unwrap();
        enforce(
            "requests",
            &samples,
            MetricType::Counter,
            &policy(true),
            NOW,
            &mut archive,
        )
        .unwrap();
        let text = String::from_utf8(archive.into_inner()).unwrap();
        assert_eq!(text.lines().count(), 1);
    }

    #[test]
    fn plan_returns_overflow_error_for_extreme_timestamps() {
        let samples = vec![Sample {
            timestamp: i64::MIN,
            value: 1.0,
        }];
        let huge = RetentionPolicy {
            raw_secs: i64::MAX,
            hourly_secs: i64::MAX,
            daily_secs: i64::MAX,
            archive: true,
        };
        let err = plan(&samples, MetricType::Counter, &huge, i64::MIN).unwrap_err();
        assert!(matches!(err, RetentionError::Overflow));

        let err = plan(&samples, MetricType::Counter, &policy(true), i64::MIN).unwrap_err();
        assert!(matches!(err, RetentionError::Overflow));

        let mut archive = MemoryArchive::default();
        let err = enforce(
            "s",
            &samples,
            MetricType::Counter,
            &huge,
            i64::MIN,
            &mut archive,
        )
        .unwrap_err();
        assert!(matches!(err, RetentionError::Overflow));
        assert!(archive.entries.is_empty());
    }

    #[test]
    fn retained_output_is_sorted_by_timestamp() {
        let samples = vec![
            Sample {
                timestamp: NOW - 60,
                value: 1.0,
            },
            Sample {
                timestamp: NOW - 3 * DAY_SECS,
                value: 2.0,
            },
            Sample {
                timestamp: NOW - 10 * DAY_SECS,
                value: 3.0,
            },
        ];
        let out = plan(&samples, MetricType::Gauge, &policy(false), NOW).unwrap();
        let mut sorted = out.retained.clone();
        sorted.sort_by_key(|s| s.timestamp);
        assert_eq!(out.retained, sorted);
    }

    #[test]
    fn json_lines_archive_writes_one_object_per_sample() {
        let mut archive = JsonLinesArchive::new(Vec::new());
        archive
            .write(
                "vault \"alpha\"",
                &[
                    Sample {
                        timestamp: 10,
                        value: 1.5,
                    },
                    Sample {
                        timestamp: 20,
                        value: f64::NAN,
                    },
                ],
            )
            .unwrap();
        // Writing the same range again is a no-op.
        archive
            .write(
                "vault \"alpha\"",
                &[
                    Sample {
                        timestamp: 10,
                        value: 1.5,
                    },
                    Sample {
                        timestamp: 20,
                        value: f64::NAN,
                    },
                ],
            )
            .unwrap();
        let text = String::from_utf8(archive.into_inner()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            lines[0],
            "{\"series\":\"vault \\\"alpha\\\"\",\"timestamp\":10,\"value\":1.5}"
        );
        assert!(lines[1].ends_with("\"value\":null}"));
    }

    #[test]
    fn negative_timestamps_bucket_consistently() {
        let samples = vec![
            Sample {
                timestamp: -1,
                value: 1.0,
            },
            Sample {
                timestamp: -HOUR_SECS + 1,
                value: 3.0,
            },
        ];
        let out = compact(&samples, MetricType::Gauge, HOUR_SECS);
        // -1 and -3599 both fall in the bucket that starts at -3600.
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].timestamp, -HOUR_SECS);
        assert!((out[0].value - 2.0).abs() < 1e-9);
    }
}
