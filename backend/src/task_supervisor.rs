//! Shared helper for spawning long-running background tasks under supervision.
//!
//! A supervised task is spawned with a name. If the task panics or exits
//! unexpectedly, the supervisor observes the `JoinHandle`, logs the panic with
//! the task name, increments a panic metric, and restarts the task.

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinHandle;
use tracing::{error, info, warn};

/// Global counter of observed task panics, keyed by task name.
static PANIC_COUNTS: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<String, u64>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

/// Global counter of task restarts, keyed by task name.
static RESTART_COUNTS: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<String, u64>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

/// Total number of panics observed across all supervised tasks.
static TOTAL_PANICS: AtomicU64 = AtomicU64::new(0);

/// Total number of restarts performed across all supervised tasks.
static TOTAL_RESTARTS: AtomicU64 = AtomicU64::new(0);

/// Returns the number of panics observed for the given task name.
pub fn panic_count(task_name: &str) -> u64 {
    PANIC_COUNTS
        .lock()
        .expect("panic counts mutex poisoned")
        .get(task_name)
        .copied()
        .unwrap_or(0)
}

/// Returns the number of restarts performed for the given task name.
pub fn restart_count(task_name: &str) -> u64 {
    RESTART_COUNTS
        .lock()
        .expect("restart counts mutex poisoned")
        .get(task_name)
        .copied()
        .unwrap_or(0)
}

/// Returns the total number of panics observed across all supervised tasks.
pub fn total_panics() -> u64 {
    TOTAL_PANICS.load(Ordering::SeqCst)
}

/// Returns the total number of restarts performed across all supervised tasks.
pub fn total_restarts() -> u64 {
    TOTAL_RESTARTS.load(Ordering::SeqCst)
}

fn record_panic(task_name: &str) {
    TOTAL_PANICS.fetch_add(1, Ordering::SeqCst);
    let mut counts = PANIC_COUNTS
        .lock()
        .expect("panic counts mutex poisoned");
    *counts.entry(task_name.to_string()).or_insert(0) += 1;
}

fn record_restart(task_name: &str) {
    TOTAL_RESTARTS.fetch_add(1, Ordering::SeqCst);
    let mut counts = RESTART_COUNTS
        .lock()
        .expect("restart counts mutex poisoned");
    *counts.entry(task_name.to_string()).or_insert(0) += 1;
}

/// Configuration for a supervised task.
#[derive(Debug, Clone)]
pub struct SupervisorConfig {
    /// Delay before restarting a task after it exits or panics.
    pub restart_delay: Duration,
    /// Maximum number of restarts before giving up. `None` means unlimited.
    pub max_restarts: Option<u64>,
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        Self {
            restart_delay: Duration::from_millis(100),
            max_restarts: None,
        }
    }
}

/// Spawns a named async task under supervision.
///
/// The provided factory is invoked to create the task's future on every run.
/// If the future panics or returns, the supervisor logs the event, increments
/// the appropriate metric, and restarts the task after `restart_delay`.
///
/// Returns a `JoinHandle` for the supervisor loop itself. The supervisor loop
/// runs until `max_restarts` is reached (if configured) or the handle is
/// aborted.
pub fn spawn_supervised<F, Fut>(task_name: impl Into<String>, factory: F) -> JoinHandle<()>
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    spawn_supervised_with_config(task_name, factory, SupervisorConfig::default())
}

/// Spawns a named async task under supervision with a custom configuration.
pub fn spawn_supervised_with_config<F, Fut>(
    task_name: impl Into<String>,
    factory: F,
    config: SupervisorConfig,
) -> JoinHandle<()>
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let task_name = task_name.into();
    let factory = Arc::new(factory);

    tokio::spawn(async move {
        let mut restarts: u64 = 0;

        loop {
            let name_for_task = task_name.clone();
            let factory_for_task = Arc::clone(&factory);

            // Run the task in its own spawned task so panics are isolated and
            // observable via the JoinHandle.
            let handle = tokio::spawn(async move {
                let fut = factory_for_task();
                fut.await;
            });

            match handle.await {
                Ok(()) => {
                    warn!(
                        task = %name_for_task,
                        "Supervised task exited unexpectedly; restarting"
                    );
                }
                Err(join_err) => {
                    if join_err.is_panic() {
                        let panic_payload = join_err.into_panic();
                        let panic_msg = if let Some(s) = panic_payload.downcast_ref::<&str>() {
                            (*s).to_string()
                        } else if let Some(s) = panic_payload.downcast_ref::<String>() {
                            s.clone()
                        } else {
                            "<non-string panic payload>".to_string()
                        };

                        record_panic(&name_for_task);
                        error!(
                            task = %name_for_task,
                            panic = %panic_msg,
                            "Supervised task panicked; restarting"
                        );
                    } else if join_err.is_cancelled() {
                        info!(
                            task = %name_for_task,
                            "Supervised task was cancelled; restarting"
                        );
                    } else {
                        error!(
                            task = %name_for_task,
                            error = %join_err,
                            "Supervised task failed; restarting"
                        );
                    }
                }
            }

            restarts += 1;
            record_restart(&task_name);

            if let Some(max) = config.max_restarts {
                if restarts >= max {
                    error!(
                        task = %task_name,
                        restarts = restarts,
                        "Supervised task reached maximum restart limit; giving up"
                    );
                    break;
                }
            }

            if !config.restart_delay.is_zero() {
                tokio::time::sleep(config.restart_delay).await;
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;
    use tokio::time::{sleep, Duration};

    #[tokio::test]
    async fn panicking_task_is_reported_and_restarted() {
        let runs = Arc::new(AtomicUsize::new(0));
        let runs_clone = Arc::clone(&runs);

        let task_name = format!("test_panicking_task_{}", std::process::id());
        let name_for_factory = task_name.clone();

        let handle = spawn_supervised_with_config(
            task_name.clone(),
            move || {
                let runs = Arc::clone(&runs_clone);
                let name = name_for_factory.clone();
                async move {
                    let run = runs.fetch_add(1, Ordering::SeqCst);
                    if run == 0 {
                        panic!("deliberate panic in {name}");
                    }
                    // On subsequent runs, stay alive briefly so the test can
                    // observe the restart.
                    sleep(Duration::from_millis(50)).await;
                }
            },
            SupervisorConfig {
                restart_delay: Duration::from_millis(10),
                max_restarts: Some(2),
            },
        );

        // Wait for the supervisor to observe the panic and restart.
        let mut waited = 0;
        while panic_count(&task_name) == 0 && waited < 200 {
            sleep(Duration::from_millis(10)).await;
            waited += 1;
        }

        assert_eq!(
            panic_count(&task_name),
            1,
            "expected exactly one panic to be recorded for {task_name}"
        );
        assert!(
            restart_count(&task_name) >= 1,
            "expected the task to be restarted after panicking"
        );
        assert!(
            runs.load(Ordering::SeqCst) >= 2,
            "expected the task factory to be invoked at least twice"
        );

        // Let the supervisor finish its configured restarts.
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }

    #[tokio::test]
    async fn exiting_task_is_restarted() {
        let runs = Arc::new(AtomicUsize::new(0));
        let runs_clone = Arc::clone(&runs);

        let task_name = format!("test_exiting_task_{}", std::process::id());

        let handle = spawn_supervised_with_config(
            task_name.clone(),
            move || {
                let runs = Arc::clone(&runs_clone);
                async move {
                    runs.fetch_add(1, Ordering::SeqCst);
                }
            },
            SupervisorConfig {
                restart_delay: Duration::from_millis(5),
                max_restarts: Some(3),
            },
        );

        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;

        assert!(
            runs.load(Ordering::SeqCst) >= 3,
            "expected the task to be restarted multiple times"
        );
        assert_eq!(
            panic_count(&task_name),
            0,
            "exiting without panic should not record a panic"
        );
    }
}