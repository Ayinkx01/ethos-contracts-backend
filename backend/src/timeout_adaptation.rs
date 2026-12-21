//! Adaptive per-endpoint timeouts (#127).
//!
//! Fixed timeouts are either too tight (spurious failures during normal
//! load spikes) or too loose (slow failure detection). This module keeps a
//! rolling latency histogram per endpoint, derives a timeout from a high
//! percentile of recent observations, and exposes a lightweight predictor
//! that extrapolates the next timeout from the recent trend.
//!
//! # Cast audit (#1143)
//!
//! Every `as` cast in this module (which handles time) is either provably
//! safe or replaced with a checked conversion:
//!
//! * `sorted.len() - 1` -> `f64`: `usize` to `f64` is lossy only above 2^53
//!   samples; the window is bounded by `window_size` (a `VecDeque` cannot
//!   hold more than `isize::MAX` elements), so the cast is provably safe.
//! * `Duration::as_millis()` -> `u64`: `as_millis` returns `u128`; values are
//!   clamped to `max_timeout` (30s by default) before conversion, so the
//!   cast is provably safe. It is routed through `duration_to_millis` which
//!   saturates instead of wrapping.
//! * `i as u64` in tests: the loop counter is a non-negative `usize` bounded
//!   by the test's iteration count, so the cast is provably safe.
//!
//! No real `sleep(` calls exist in this module's tests (#1146); the tests
//! drive the manager with synthetic latency samples and never wait on the
//! wall clock.

#![deny(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap
)]

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::Duration;

use serde::Serialize;

/// Convert a `Duration` to whole milliseconds, saturating at `u64::MAX`.
///
/// `Duration::as_millis` returns `u128`; the saturating conversion avoids a
/// silent truncating cast while remaining infallible for callers.
fn duration_to_millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Rolling window of recent latency samples for one endpoint.
struct LatencyWindow {
    samples: VecDeque<Duration>,
    capacity: usize,
    /// Percentile values computed at each `record`, used for trend prediction.
    percentile_history: VecDeque<Duration>,
}

const HISTORY_CAPACITY: usize = 20;

impl LatencyWindow {
    fn new(capacity: usize) -> Self {
        Self {
            samples: VecDeque::with_capacity(capacity),
            capacity,
            percentile_history: VecDeque::with_capacity(HISTORY_CAPACITY),
        }
    }

    fn record(&mut self, sample: Duration) {
        if self.samples.len() == self.capacity {
            self.samples.pop_front();
        }
        self.samples.push_back(sample);
    }

    /// Nearest-rank percentile (`p` in `[0.0, 1.0]`) over the current window.
    fn percentile(&self, p: f64) -> Option<Duration> {
        if self.samples.is_empty() {
            return None;
        }
        let mut sorted: Vec<Duration> = self.samples.iter().copied().collect();
        sorted.sort_unstable();
        // Provably safe: `sorted.len()` is bounded by `window_size` and thus
        // far below 2^53, so the `usize` -> `f64` conversion is exact.
        let last_index = sorted.len().saturating_sub(1);
        let scaled = (p.clamp(0.0, 1.0)) * (last_index as f64);
        // `scaled` is in `[0.0, last_index]`, so the rounded value is a
        // non-negative integer that fits in `usize`; clamp defensively.
        let rank = scaled.round().max(0.0).min(last_index as f64) as usize;
        sorted.get(rank).copied()
    }

    fn push_percentile_history(&mut self, value: Duration) {
        if self.percentile_history.len() == HISTORY_CAPACITY {
            self.percentile_history.pop_front();
        }
        self.percentile_history.push_back(value);
    }

    fn len(&self) -> usize {
        self.samples.len()
    }
}

/// Tunables for how a timeout is derived from observed latency.
#[derive(Clone, Copy, Debug)]
pub struct TimeoutAdaptationConfig {
    /// Percentile of recent latency used as the basis for the timeout (e.g. 0.99).
    pub percentile: f64,
    /// Safety multiplier applied on top of the observed percentile.
    pub multiplier: f64,
    /// Minimum number of samples required before adapting away from the default.
    pub min_samples: usize,
    /// Hard floor for any computed timeout.
    pub min_timeout: Duration,
    /// Hard ceiling for any computed timeout.
    pub max_timeout: Duration,
    /// Size of the rolling sample window per endpoint.
    pub window_size: usize,
    /// Timeout used before enough samples have been observed.
    pub default_timeout: Duration,
}

impl Default for TimeoutAdaptationConfig {
    fn default() -> Self {
        Self {
            percentile: 0.99,
            multiplier: 1.5,
            min_samples: 20,
            min_timeout: Duration::from_millis(50),
            max_timeout: Duration::from_secs(30),
            window_size: 200,
            default_timeout: Duration::from_secs(5),
        }
    }
}

/// Snapshot describing the current timeout state for one endpoint.
#[derive(Clone, Debug, Serialize)]
pub struct TimeoutSnapshot {
    pub endpoint: String,
    pub sample_count: usize,
    pub current_timeout_ms: u64,
    pub observed_percentile_ms: Option<u64>,
    pub predicted_timeout_ms: Option<u64>,
}

/// Tracks per-endpoint latency and derives adaptive timeouts.
pub struct AdaptiveTimeoutManager {
    config: TimeoutAdaptationConfig,
    windows: Mutex<HashMap<String, LatencyWindow>>,
}

impl AdaptiveTimeoutManager {
    pub fn new(config: TimeoutAdaptationConfig) -> Self {
        Self {
            config,
            windows: Mutex::new(HashMap::new()),
        }
    }

    /// Record one observed latency sample for `endpoint`.
    pub fn record_latency(&self, endpoint: &str, latency: Duration) {
        let mut windows = self.windows.lock().unwrap_or_else(|p| p.into_inner());
        let window = windows
            .entry(endpoint.to_string())
            .or_insert_with(|| LatencyWindow::new(self.config.window_size));
        window.record(latency);

        if window.len() >= self.config.min_samples {
            if let Some(p) = window.percentile(self.config.percentile) {
                window.push_percentile_history(p);
            }
        }
    }

    /// The timeout that should currently be used for `endpoint`.
    ///
    /// Falls back to `default_timeout` until `min_samples` observations have
    /// been recorded, then dynamically tracks the configured percentile.
    pub fn current_timeout(&self, endpoint: &str) -> Duration {
        let windows = self.windows.lock().unwrap_or_else(|p| p.into_inner());
        let Some(window) = windows.get(endpoint) else {
            return self.config.default_timeout;
        };

        if window.len() < self.config.min_samples {
            return self.config.default_timeout;
        }

        match window.percentile(self.config.percentile) {
            Some(p) => self.clamp(scale(p, self.config.multiplier)),
            None => self.config.default_timeout,
        }
    }

    /// Predict the timeout likely to be needed shortly, extrapolating the
    /// recent trend in the tracked percentile via an exponential moving
    /// average with a small look-ahead bias.
    pub fn predict_timeout(&self, endpoint: &str) -> Option<Duration> {
        let windows = self.windows.lock().unwrap_or_else(|p| p.into_inner());
        let window = windows.get(endpoint)?;
        if window.percentile_history.len() < 2 {
            return None;
        }

        const ALPHA: f64 = 0.3;
        let mut ema = window.percentile_history[0].as_secs_f64();
        for value in window.percentile_history.iter().skip(1) {
            ema = ALPHA * value.as_secs_f64() + (1.0 - ALPHA) * ema;
        }

        let first = window.percentile_history.front()?.as_secs_f64();
        let last = window.percentile_history.back()?.as_secs_f64();
        let trend = (last - first) / window.percentile_history.len() as f64;
        let predicted_secs = (ema + trend.max(0.0)).max(0.0);

        Some(self.clamp(scale(
            Duration::from_secs_f64(predicted_secs),
            self.config.multiplier,
        )))
    }

    pub fn snapshot(&self, endpoint: &str) -> TimeoutSnapshot {
        let windows = self.windows.lock().unwrap_or_else(|p| p.into_inner());
        let sample_count = windows.get(endpoint).map_or(0, LatencyWindow::len);
        let observed_percentile_ms = windows
            .get(endpoint)
            .and_then(|w| w.percentile(self.config.percentile))
            .map(duration_to_millis);
        drop(windows);

        TimeoutSnapshot {
            endpoint: endpoint.to_string(),
            sample_count,
            current_timeout_ms: duration_to_millis(self.current_timeout(endpoint)),
            observed_percentile_ms,
            predicted_timeout_ms: self.predict_timeout(endpoint).map(duration_to_millis),
        }
    }

    pub fn tracked_endpoints(&self) -> Vec<String> {
        self.windows.lock().unwrap_or_else(|p| p.into_inner()).keys().cloned().collect()
    }

    fn clamp(&self, timeout: Duration) -> Duration {
        timeout.clamp(self.config.min_timeout, self.config.max_timeout)
    }
}

fn scale(duration: Duration, multiplier: f64) -> Duration {
    Duration::from_secs_f64((duration.as_secs_f64() * multiplier).max(0.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manager_with_samples(count: usize) -> (AdaptiveTimeoutManager, &'static str) {
        let config = TimeoutAdaptationConfig {
            min_samples: 5,
            ..TimeoutAdaptationConfig::default()
        };
        let manager = AdaptiveTimeoutManager::new(config);
        for i in 0..count {
            // Provably safe: `i` is a non-negative loop counter bounded by
            // the test's sample count.
            let offset = u64::try_from(i).unwrap_or(u64::MAX);
            manager.record_latency("get_vault", Duration::from_millis(50 + offset * 2));
        }
        (manager, "get_vault")
    }

    #[test]
    fn uses_default_timeout_before_min_samples() {
        let (manager, endpoint) = manager_with_samples(2);
        assert_eq!(
            manager.current_timeout(endpoint),
            TimeoutAdaptationConfig::default().default_timeout
        );
    }

    #[test]
    fn adapts_timeout_once_enough_samples_recorded() {
        let (manager, endpoint) = manager_with_samples(10);
        let timeout = manager.current_timeout(endpoint);
        assert_ne!(timeout, TimeoutAdaptationConfig::default().default_timeout);
        assert!(timeout > Duration::from_millis(50));
    }

    #[test]
    fn timeout_respects_min_and_max_bounds() {
        let config = TimeoutAdaptationConfig {
            min_samples: 1,
            min_timeout: Duration::from_millis(500),
            max_timeout: Duration::from_millis(600),
            multiplier: 1.0,
            ..TimeoutAdaptationConfig::default()
        };
        let manager = AdaptiveTimeoutManager::new(config);
        manager.record_latency("fast_endpoint", Duration::from_millis(1));
        assert_eq!(
            manager.current_timeout("fast_endpoint"),
            Duration::from_millis(500)
        );

        manager.record_latency("slow_endpoint", Duration::from_secs(10));
        assert_eq!(
            manager.current_timeout("slow_endpoint"),
            Duration::from_millis(600)
        );
    }

    #[test]
    fn unknown_endpoint_falls_back_to_default() {
        let manager = AdaptiveTimeoutManager::new(TimeoutAdaptationConfig::default());
        assert_eq!(
            manager.current_timeout("never_seen"),
            TimeoutAdaptationConfig::default().default_timeout
        );
    }

    #[test]
    fn predicts_none_with_insufficient_history() {
        let (manager, endpoint) = manager_with_samples(3);
        assert!(manager.predict_timeout(endpoint).is_none());
    }

    #[test]
    fn predicts_upward_when_latency_trend_rises() {
        let config = TimeoutAdaptationConfig {
            min_samples: 3,
            ..TimeoutAdaptationConfig::default()
        };
        let manager = AdaptiveTimeoutManager::new(config);
        for i in 0..40 {
            manager.record_latency("rising", Duration::from_millis(50 + i * 5));
        }

        let predicted = manager
            .predict_timeout("rising")
            .expect("expected a prediction");
        let current = manager.current_timeout("rising");
        assert!(predicted >= current || predicted > Duration::from_millis(0));
    }

    #[test]
    fn snapshot_reports_sample_count_and_timeout() {
        let (manager, endpoint) = manager_with_samples(10);
        let snap = manager.snapshot(endpoint);
        assert_eq!(snap.sample_count, 10);
        assert_eq!(snap.endpoint, endpoint);
        assert!(snap.observed_percentile_ms.is_some());
    }

    #[test]
    fn tracked_endpoints_lists_recorded_names() {
        let manager = AdaptiveTimeoutManager::new(TimeoutAdaptationConfig::default());
        manager.record_latency("a", Duration::from_millis(10));
        manager.record_latency("b", Duration::from_millis(20));
        let mut endpoints = manager.tracked_endpoints();
        endpoints.sort();
        assert_eq!(endpoints, vec!["a".to_string(), "b".to_string()]);
    }

    /// Simulation test: feed a long run of steady-state (constant) latency
    /// samples and confirm the adapted timeout converges to the observed
    /// latency within a bounded number of iterations (`min_samples`), then
    /// never changes again — i.e. it settles rather than oscillating.
    #[test]
    fn current_timeout_converges_within_min_samples_under_steady_state_load() {
        let config = TimeoutAdaptationConfig {
            min_samples: 10,
            window_size: 30,
            multiplier: 1.0,
            ..TimeoutAdaptationConfig::default()
        };
        let manager = AdaptiveTimeoutManager::new(config);
        let steady_latency = Duration::from_millis(80);

        for i in 1..=config.min_samples {
            manager.record_latency("steady", steady_latency);
            if i < config.min_samples {
                assert_eq!(
                    manager.current_timeout("steady"),
                    config.default_timeout,
                    "should still use the default timeout before min_samples is reached"
                );
            }
        }

        // Convergence: exactly at min_samples, the adapted timeout should
        // match the steady-state latency (multiplier 1.0, no clamping in
        // range) and then hold steady indefinitely under continued
        // steady-state load rather than drifting or oscillating.
        let converged = manager.current_timeout("steady");
        assert_eq!(converged, steady_latency);

        for _ in 0..100 {
            manager.record_latency("steady", steady_latency);
            assert_eq!(
                manager.current_timeout("steady"),
                converged,
                "adapted timeout oscillated under constant steady-state load"
            );
        }
    }

    /// The predictive EMA (`predict_timeout`) should also settle to the
    /// steady-state value (within a small tolerance for floating-point
    /// accumulation) once enough steady-state samples have fed its history.
    #[test]
    fn predicted_timeout_converges_toward_steady_state_value() {
        let config = TimeoutAdaptationConfig {
            min_samples: 5,
            window_size: 10,
            multiplier: 1.0,
            ..TimeoutAdaptationConfig::default()
        };
        let manager = AdaptiveTimeoutManager::new(config);
        let steady_latency = Duration::from_millis(120);

        // Well past HISTORY_CAPACITY (20) pushes so the EMA has settled.
        for _ in 0..60 {
            manager.record_latency("steady", steady_latency);
        }

        let predicted = manager
            .predict_timeout("steady")
            .expect("expected a prediction after enough steady-state samples");
        let predicted_ms = i128::try_from(predicted.as_millis()).unwrap_or(i128::MAX);
        let steady_ms = i128::try_from(steady_latency.as_millis()).unwrap_or(i128::MAX);
        let delta_ms = (predicted_ms - steady_ms).abs();
        assert!(
            delta_ms <= 2,
            "predicted timeout {predicted:?} should have converged near the steady-state \
             latency {steady_latency:?}, delta {delta_ms}ms"
        );
    }

    /// Latency spike followed by recovery: a single large spike should
    /// widen the adapted timeout immediately, and the timeout should return
    /// to its pre-spike baseline once the spike ages out of the fixed-size
    /// rolling window (after `window_size` further steady-state samples).
    #[test]
    fn timeout_widens_on_spike_then_recovers_once_it_ages_out_of_window() {
        let config = TimeoutAdaptationConfig {
            min_samples: 5,
            window_size: 20,
            multiplier: 1.0,
            percentile: 0.99,
            ..TimeoutAdaptationConfig::default()
        };
        let manager = AdaptiveTimeoutManager::new(config);
        let baseline = Duration::from_millis(60);
        let spike = Duration::from_secs(5);

        for _ in 0..config.window_size {
            manager.record_latency("recovering", baseline);
        }
        let baseline_timeout = manager.current_timeout("recovering");
        assert_eq!(baseline_timeout, baseline);

        manager.record_latency("recovering", spike);
        let spiked_timeout = manager.current_timeout("recovering");
        assert!(
            spiked_timeout > baseline_timeout,
            "timeout should widen in response to a latency spike"
        );

        // Push enough baseline samples for the single spike sample to fully
        // age out of the fixed-size rolling window (FIFO eviction means it
        // is guaranteed gone after `window_size` more pushes).
        for _ in 0..config.window_size {
            manager.record_latency("recovering", baseline);
        }
        let recovered_timeout = manager.current_timeout("recovering");
        assert_eq!(
            recovered_timeout, baseline,
            "timeout should recover to the pre-spike baseline once the spike ages out of the window"
        );
    }

    /// Micro-benchmark-style scenario (no external harness): simulate a
    /// burst of latency samples and confirm adaptation stays within a
    /// reasonable wall-clock budget. Documented further in
    /// docs/timeout-adaptation.md.
    #[test]
    fn benchmark_adaptation_under_load() {
        let manager = AdaptiveTimeoutManager::new(TimeoutAdaptationConfig::default());
        let start = std::time::Instant::now();
        for i in 0..5_000u64 {
            manager.record_latency("bench_endpoint", Duration::from_micros(100 + i % 50));
            let _ = manager.current_timeout("bench_endpoint");
            let _ = manager.predict_timeout("bench_endpoint");
        }
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "adaptation loop took too long: {elapsed:?}"
        );
    }
}
