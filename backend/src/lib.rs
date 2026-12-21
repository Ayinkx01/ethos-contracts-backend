// Money and time modules must not silently truncate or wrap numeric casts.
// See issue #1143.
#![deny(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap
)]

pub mod acl;
pub mod alert_rules;
pub mod automated_rollback;
pub mod blue_green;
pub mod aml;
pub mod analytics;
pub mod anomaly_detection;
pub mod anomaly_explanation;
#[cfg(test)]
mod api_versioning_tests;
#[cfg(test)]
mod alert_metrics_tests;
pub mod audit;
pub mod backup_validation;
pub mod batch_conditional_completion;
pub mod batching;
pub mod bulk_operations;
#[cfg(test)]
mod bulk_operations_tests;
pub mod bulkhead;
pub mod cache;
pub mod cache_partition;
pub mod canary;
pub mod captcha;
pub mod cdc;
pub mod cdc_lag;
pub mod chaos;
pub mod circuit_breaker;
pub mod clock;
pub mod consensus;
pub mod consistency;
pub mod contract_version_check;
pub mod cost_tracking;
pub mod custom_metrics;
pub mod db;
pub mod db_read_pool;
pub mod deadlock;
pub mod decompression;
pub mod degradation;
pub mod dependency_map;
pub mod dlq;
pub mod dr_automation;
pub mod encryption;
pub mod error;
pub mod error_context;
pub mod event_sourcing;
pub mod fallback;
pub mod feature_flags;
pub mod fraud_detection;
pub mod graphql;
pub mod handlers;
pub mod health;
pub mod health_routing;
pub mod incidents;
pub mod job_queue;
pub mod lazy_metadata;
pub mod load_shedding;
pub mod log_aggregation;
pub mod log_analysis;
pub mod log_patterns;
pub mod log_search;
pub mod materialized_views;
pub mod message_queue;
pub mod metrics;
#[cfg(test)]
mod migration_rollback_tests;
pub mod models;
pub mod multilevel_cache;
pub mod notifications;
pub mod oncall;
pub mod predictive_scaling;
pub mod priority;
pub mod profiler;
#[cfg(test)]
mod property_tests;
pub mod query_cache;
pub mod realtime_dashboard;
pub mod rate_limit;
pub mod read_replica;
pub mod replay;
pub mod request_queue;
pub mod request_signing;
#[cfg(test)]
mod response_caching_tests;
pub mod retention;
pub mod retry_policy;
pub mod routes;
pub mod readiness;
pub mod rpc_pool;
pub mod saga;
pub mod schema_validation;
pub mod scheduler;
pub mod sla;
pub mod saml;
pub mod secret_rotation;
pub mod streaming;
pub mod structured_logging;
pub mod structured_logging_integration;
pub mod structured_logging_middleware;
pub mod templates;
pub mod timeout_adaptation;
pub mod timeout_policy;
pub mod token_revocation;
pub mod tracing_sampling;
pub mod two_factor;
pub mod uptime;
pub mod webauthn;
pub mod vault_assistant;
pub mod webauthn_config;
pub mod webhook;
pub mod websocket;

// Workspace lint policy: new discarded `Result` values are flagged by
// `clippy::let_underscore_must_use` (see workspace lints / clippy.toml).
// Existing intentional discards must carry an explicit justification comment
// or be converted to `.ok()` / explicit handling.
pub mod api_versioning;
pub mod batch;
pub mod cache_invalidation;
pub mod cache_metrics;
pub mod cache_recovery;
pub mod cache_warming;
pub mod compliance;
pub mod cost_estimation;
pub mod distributed_tx;
pub mod doc_generator;
pub mod ip_reputation;
pub mod jobs;
pub mod migration_testing;
pub mod pool_optimizer;
pub mod timeseries;

pub use audit::*;
pub use db::*;
pub use handlers::*;
pub use models::*;
pub use notifications::*;
pub use templates::*;
pub use websocket::*;
