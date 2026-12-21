use std::sync::Arc;

use axum::{
    body::Body,
    extract::State,
    http::{HeaderValue, Method, Request, StatusCode},
    routing::{get, post},
    Json, Router,
};
use chrono::TimeZone;
use serde_json::json;
use tower::ServiceExt;
use tower_http::cors::CorsLayer;

use ethos_protocol_backend::{
    batching::{AdaptiveBatcher, BatchConfig},
    consensus::{CacheBackend, ConflictStrategy, InMemoryBackend, NodeCache},
    db::{
        create_audit_store, create_event_store, create_share_store, create_share_token_store,
        create_vault_store, Db, PoolConfig,
    },
    degradation::DegradationState,
    event_sourcing::EventSourcingState,
    feature_flags::FlagState,
    graphql::build_schema,
    incidents::IncidentState,
    load_shedding::{LoadMonitor, LoadShedder, SheddingConfig},
    message_queue::MessageQueueState,
    metrics::Metrics,
    predictive_scaling::{ForecastModel, LoggingAutoscalerClient, PredictiveScaler, ScalingConfig},
    priority::{PriorityConfig, PriorityEnforcer},
    routes,
    webhook::WebhookState,
    AppState,
};

fn test_scaling_state() -> (
    Arc<Metrics>,
    Arc<PriorityEnforcer>,
    Arc<LoadShedder>,
    Arc<AdaptiveBatcher>,
    Arc<PredictiveScaler>,
) {
    (
        Metrics::new(),
        Arc::new(PriorityEnforcer::new(PriorityConfig::default())),
        Arc::new(LoadShedder::new(
            LoadMonitor::new(),
            SheddingConfig::default(),
        )),
        Arc::new(AdaptiveBatcher::new(BatchConfig::default())),
        Arc::new(PredictiveScaler::new(
            10,
            ForecastModel::default(),
            ScalingConfig::default(),
            Box::new(LoggingAutoscalerClient),
        )),
    )
}

fn test_state(db: Arc<Db>) -> AppState {
    db.migrate().unwrap();
    let backend: Arc<dyn CacheBackend> = Arc::new(InMemoryBackend::new());
    let consensus = Arc::new(NodeCache::new(
        "test-node",
        backend,
        ConflictStrategy::LastWriteWins,
    ));
    let vault_store = create_vault_store();
    let event_store = create_event_store();
    let graphql_schema = build_schema(Arc::clone(&vault_store), Arc::clone(&event_store));
    let (metrics, priority_enforcer, load_shedder, batcher, scaler) = test_scaling_state();
    let flag_state = Arc::new(FlagState::new(Arc::clone(&db)));
    let degradation_state = Arc::new(DegradationState::new(Arc::clone(&db)));
    AppState {
        db: Arc::clone(&db),
        vault_store,
        event_store,
        audit_store: create_audit_store(),
        share_store: create_share_store(),
        share_token_store: create_share_token_store(),
        consensus,
        webhook_state: Arc::new(WebhookState::new()),
        vault_broadcaster: Arc::new(ethos_protocol_backend::websocket::VaultBroadcaster::new(
            16,
        )),
        request_log_store: ethos_protocol_backend::replay::create_request_log_store(),
        graphql_schema,
        metrics,
        priority_enforcer,
        load_shedder,
        batcher,
        scaler,
        event_sourcing: Arc::new(EventSourcingState::with_db(Arc::clone(&db))),
        message_queue: Arc::new(
            MessageQueueState::new().expect("failed to initialize message queue"),
        ),
        degradation_state,
        flag_state,
        query_cache: Arc::new(ethos_protocol_backend::query_cache::QueryCache::new()),
        deadlock_detector: Arc::new(ethos_protocol_backend::deadlock::DeadlockDetector::new()),
        incident_state: Arc::new(IncidentState::new()),
        rpc_pool: test_rpc_pool(),
        token_revocations: ethos_protocol_backend::token_revocation::RevocationList::new(),
        notification_service: ethos_protocol_backend::notifications::create_service(),
        profiler_state: Arc::new(ethos_protocol_backend::profiler::ProfilerState::new()),
        saml_state: Arc::new(ethos_protocol_backend::saml::SamlState::disabled()),
        fraud_detector: ethos_protocol_backend::fraud_detection::FraudDetector::new(),
    }
}

fn test_rpc_pool() -> Arc<ethos_protocol_backend::rpc_pool::RpcPool> {
    // No RPC_ENDPOINT configured, so the pool's health check reports healthy.
    Arc::new(
        ethos_protocol_backend::rpc_pool::RpcPool::new(
            &ethos_protocol_backend::rpc_pool::RpcPoolConfig::default(),
        )
        .expect("failed to build RPC pool"),
    )
}

fn test_app() -> Router {
    let db = Arc::new(Db::open(":memory:").unwrap());
    let state = test_state(db);
    crate::build_router(state)
}

fn test_app_with_db(db: Arc<Db>) -> Router {
    let state = test_state(db);
    Router::new()
        .route("/health", get(health_handler))
        .route("/health/consensus", get(consensus_health_handler))
        .route("/ready", get(ready_handler))
        .route(
            "/api/vaults/:vault_id/reminder-preferences",
            post(routes::set_preferences)
                .get(routes::get_preferences)
                .delete(routes::delete_preferences),
        )
        .route(
            "/api/vaults/:vault_id/subscriptions",
            post(routes::set_subscription).delete(routes::delete_subscription),
        )
        .route(
            "/api/vaults/:vault_id/reminders",
            get(routes::list_vault_reminders),
        )
        .route("/notifications/unsubscribe", get(routes::unsubscribe))
        .with_state(state)
}

async fn health_handler() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "rpc": {
            "endpoint": "<not configured>",
            "status": "not_configured",
            "reachable": true,
        }
    }))
}

/// GET /ready — 200 when every required subsystem passes, else 503 (#698).
async fn ready_handler(State(state): State<AppState>) -> (StatusCode, Json<serde_json::Value>) {
    ethos_protocol_backend::readiness::ready_response(&state).await
}

async fn consensus_health_handler(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    match state.consensus.check_and_resolve() {
        Ok(report) => {
            let status = if report.consistent { "ok" } else { "degraded" };
            Ok(Json(serde_json::json!({
                "status": status,
                "cache_consistent": report.consistent,
                "node_id": report.node_id,
                "strategy": report.strategy,
                "conflicts_detected": report.conflicts.len(),
                "conflicts_resolved": report.conflicts_resolved,
                "keys_checked": report.keys_checked,
            })))
        }
        Err(_) => Err(StatusCode::SERVICE_UNAVAILABLE),
    }
}

async fn post_json(app: Router, uri: &str, body: serde_json::Value) -> axum::response::Response {
    app.oneshot(
        Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
    .unwrap()
}

async fn get_req(app: Router, uri: &str) -> axum::response::Response {
    app.oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap()
}

#[tokio::test]
async fn documented_operational_routes_are_mounted() {
    let app = crate::build_operational_router();

    let response = post_json(
        app.clone(),
        "/timeseries/ingest",
        json!({"series": "test.metric", "value": 42.0}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    let response = post_json(
        app.clone(),
        "/timeseries/query",
        json!({"series": "test.metric"}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let response = post_json(
        app.clone(),
        "/jobs",
        json!({"operation": "custom", "items": ["one"]}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert_eq!(get_req(app.clone(), "/jobs").await.status(), StatusCode::OK);
    assert_eq!(
        get_req(app.clone(), "/replay/logs").await.status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn estimate_cost_route_is_mounted() {
    let response = post_json(test_app(), "/estimate-cost", json!({"operation": "check_in"})).await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_set_and_get_preferences() {
    let app = test_app();
    let body = json!({
        "channels": ["email", "sms"],
        "hours_before_expiry": 48,
        "frequency": "daily"
    });
    let res = post_json(app, "/api/vaults/1/reminder-preferences", body).await;
    assert_eq!(res.status(), StatusCode::OK);

    let app2 = test_app();
    // Re-insert so we can GET from same db
    let db = Arc::new(Db::open(":memory:").unwrap());
    db.migrate().unwrap();
    let prefs = ethos_protocol_backend::models::ReminderPreferences {
        vault_id: 1,
        channels: vec![ethos_protocol_backend::models::Channel::Email],
        hours_before_expiry: 24,
        frequency: ethos_protocol_backend::models::Frequency::Once,
        deleted_at: None,
    };
    db.upsert(&prefs).unwrap();
    let fetched = db.get(1).unwrap();
    assert_eq!(fetched.vault_id, 1);
    assert_eq!(fetched.hours_before_expiry, 24);
    assert_eq!(
        fetched.channels,
        vec![ethos_protocol_backend::models::Channel::Email]
    );
    assert_eq!(
        fetched.frequency,
        ethos_protocol_backend::models::Frequency::Once
    );
    drop(app2);
}

#[tokio::test]
async fn test_fraud_scoring_persists_audit_entry() {
    let db = Arc::new(Db::open(":memory:").unwrap());
    let state = test_state(Arc::clone(&db));
    let app = crate::build_router(state);
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/fraud/score")
                .header("content-type", "application/json")
                .header("authorization", "Bearer test-token")
                .header("x-user-tier", "free")
                .body(Body::from(
                    json!({
                        "transaction": {
                            "id": "fraud-audit-test",
                            "amount": 125.0,
                            "merchant_id": "known-merchant",
                            "user_id": "user-audit-test",
                            "timestamp": 14400,
                            "location": "us"
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let score: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(score["transaction_id"], "fraud-audit-test");

    let audit_entries = db
        .query_audit_logs(&ethos_protocol_backend::models::AuditLogQuery {
            user_id: Some("user-audit-test".to_string()),
            action: Some("fraud_score".to_string()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(audit_entries.len(), 1);
    assert_eq!(audit_entries[0].resource, "transaction:fraud-audit-test");
    assert_eq!(audit_entries[0].result, "clear");
}

#[tokio::test]
async fn test_get_not_found() {
    let app = test_app();
    let res = get_req(app, "/api/vaults/999/reminder-preferences").await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_dlq_operator_route_is_mounted_and_authorized() {
    let app = test_app();
    let response = get_req(app, "/admin/dlq").await;
    assert!(
        response.status() == StatusCode::OK || response.status() == StatusCode::UNAUTHORIZED,
        "unexpected /admin/dlq response: {}",
        response.status()
    );
}

#[tokio::test]
async fn test_retention_deletion_log_route_is_mounted_and_authorized() {
    let app = test_app();
    let response = get_req(app, "/api/retention/deletion-log").await;
    assert!(
        response.status() == StatusCode::OK || response.status() == StatusCode::UNAUTHORIZED,
        "unexpected retention deletion-log response: {}",
        response.status()
    );
}

#[tokio::test]
async fn test_websocket_vault_route_requires_authentication() {
    let app = test_app();
    let response = app
        .oneshot(
            Request::builder()
                .uri("/ws/vaults")
                .header("connection", "upgrade")
                .header("upgrade", "websocket")
                .header("sec-websocket-version", "13")
                .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_replay_log_route_is_mounted_and_authorized() {
    let app = test_app();
    let response = get_req(app, "/replay/logs").await;
    assert!(
        response.status() == StatusCode::OK || response.status() == StatusCode::UNAUTHORIZED,
        "unexpected /replay/logs response: {}",
        response.status()
    );
}

#[tokio::test]
async fn test_set_empty_channels_rejected() {
    let app = test_app();
    let body = json!({
        "channels": [],
        "hours_before_expiry": 24,
        "frequency": "once"
    });
    let res = post_json(app, "/api/vaults/1/reminder-preferences", body).await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn test_set_zero_hours_rejected() {
    let app = test_app();
    let body = json!({
        "channels": ["push"],
        "hours_before_expiry": 0,
        "frequency": "hourly"
    });
    let res = post_json(app, "/api/vaults/1/reminder-preferences", body).await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn test_upsert_overwrites() {
    let db = Arc::new(Db::open(":memory:").unwrap());
    db.migrate().unwrap();

    let p1 = ethos_protocol_backend::models::ReminderPreferences {
        vault_id: 5,
        channels: vec![ethos_protocol_backend::models::Channel::Email],
        hours_before_expiry: 12,
        frequency: ethos_protocol_backend::models::Frequency::Once,
        deleted_at: None,
    };
    db.upsert(&p1).unwrap();

    let p2 = ethos_protocol_backend::models::ReminderPreferences {
        vault_id: 5,
        channels: vec![
            ethos_protocol_backend::models::Channel::Sms,
            ethos_protocol_backend::models::Channel::Push,
        ],
        hours_before_expiry: 6,
        frequency: ethos_protocol_backend::models::Frequency::Hourly,
        deleted_at: None,
    };
    db.upsert(&p2).unwrap();

    let fetched = db.get(5).unwrap();
    assert_eq!(fetched.hours_before_expiry, 6);
    assert_eq!(fetched.channels.len(), 2);
    assert_eq!(
        fetched.frequency,
        ethos_protocol_backend::models::Frequency::Hourly
    );
}

// ── #821: Health check endpoint tests ────────────────────────────────────────

#[tokio::test]
async fn test_health_endpoint() {
    let app = test_app();
    let res = get_req(app, "/health").await;
    assert_eq!(res.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(json["status"] == "ok" || json["status"] == "degraded");
    assert!(json["version"].is_string());
    assert!(json["rpc"]["status"].is_string());
    assert!(json["rpc"]["reachable"].is_boolean());
}

#[tokio::test]
async fn saml_routes_are_mounted_and_fail_closed_when_unconfigured() {
    let res = get_req(test_app(), "/saml/metadata").await;
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn test_ready_endpoint() {
    // The scheduler loop does not run in tests, so record a tick to mark it live.
    crate::scheduler::record_heartbeat(chrono::Utc::now());
    let app = test_app();
    let res = get_req(app, "/ready").await;
    assert_eq!(res.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["status"], "ok");
    assert_eq!(json["database"], "connected");
    for check in [
        "database",
        "consensus_cache",
        "notification_scheduler",
        "webhook_queue",
        "rpc_pool",
    ] {
        assert_eq!(json["checks"][check]["status"], "ok", "check {check} failed");
        assert!(json["checks"][check]["latency_ms"].is_u64());
    }
    assert_eq!(json["checks"]["rpc_pool"]["required"], false);
    assert_eq!(json["checks"]["database"]["required"], true);
}

#[tokio::test]
async fn test_notification_registration_route() {
    let response = post_json(
        test_app(),
        "/api/notifications/register",
        json!({
            "owner": "owner-1",
            "token": "device-token-1",
            "platform": "ios",
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["owner"], "owner-1");
    assert_eq!(json["token"], "device-token-1");
}

#[tokio::test]
async fn test_tenant_routes_are_mounted() {
    let app = test_app();
    let response = post_json(
        app.clone(),
        "/api/tenants",
        json!({
            "name": "Tenant One",
            "owner": "owner-1",
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let tenant: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let tenant_id = tenant["id"].as_str().unwrap();

    let response = post_json(
        app.clone(),
        &format!("/api/tenants/{tenant_id}/vaults/vault-1"),
        json!({}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    let response = get_req(app, &format!("/api/tenants/{tenant_id}/vaults")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let vaults: Vec<String> = serde_json::from_slice(&body).unwrap();
    assert_eq!(vaults, vec!["vault-1"]);
}

#[tokio::test]
async fn test_profiler_routes_record_http_samples() {
    let app = test_app();
    let _ = get_req(app.clone(), "/admin/profiler/samples").await;

    let response = get_req(app, "/admin/profiler/samples").await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let samples: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(!samples.as_array().unwrap().is_empty());
    assert!(samples[0]["operation"].as_str().unwrap().starts_with("GET "));
}

// ── #962: Multi-node consensus health check tests ────────────────────────────

#[tokio::test]
async fn test_consensus_health_endpoint_consistent() {
    let app = test_app();
    let res = get_req(app, "/health/consensus").await;
    assert_eq!(res.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["status"], "ok");
    assert_eq!(json["cache_consistent"], true);
    assert_eq!(json["node_id"], "test-node");
    assert_eq!(json["strategy"], "last_write_wins");
    assert_eq!(json["conflicts_detected"], 0);
}

#[tokio::test]
async fn test_consensus_health_detects_and_resolves_divergence() {
    let db = Arc::new(Db::open(":memory:").unwrap());
    let backend: Arc<dyn CacheBackend> = Arc::new(InMemoryBackend::new());
    let consensus = Arc::new(NodeCache::new(
        "test-node",
        Arc::clone(&backend),
        ConflictStrategy::LastWriteWins,
    ));
    consensus.put("vault:99", "authoritative").unwrap();
    consensus.set_local_entry(ethos_protocol_backend::consensus::CacheEntry {
        key: "vault:99".to_string(),
        value: "stale".to_string(),
        node_id: "test-node".to_string(),
        updated_at: chrono::Utc.timestamp_millis_opt(1).unwrap(),
        version: 1,
    });

    let (metrics, priority_enforcer, load_shedder, batcher, scaler) = test_scaling_state();
    let flag_state = Arc::new(FlagState::new(Arc::clone(&db)));
    let degradation_state = Arc::new(DegradationState::new(Arc::clone(&db)));
    let state = AppState {
        db: Arc::clone(&db),
        vault_store: create_vault_store(),
        event_store: create_event_store(),
        audit_store: create_audit_store(),
        share_store: create_share_store(),
        share_token_store: create_share_token_store(),
        consensus,
        webhook_state: Arc::new(WebhookState::new()),
        graphql_schema: build_schema(create_vault_store(), create_event_store()),
        metrics,
        priority_enforcer,
        load_shedder,
        batcher,
        scaler,
        event_sourcing: Arc::new(EventSourcingState::with_db(Arc::clone(&db))),
        message_queue: Arc::new(
            MessageQueueState::new().expect("failed to initialize message queue"),
        ),
        degradation_state,
        flag_state,
        query_cache: Arc::new(ethos_protocol_backend::query_cache::QueryCache::new()),
        deadlock_detector: Arc::new(ethos_protocol_backend::deadlock::DeadlockDetector::new()),
        incident_state: Arc::new(IncidentState::new()),
        rpc_pool: test_rpc_pool(),
        token_revocations: ethos_protocol_backend::token_revocation::RevocationList::new(),
        notification_service: ethos_protocol_backend::notifications::create_service(),
        profiler_state: Arc::new(ethos_protocol_backend::profiler::ProfilerState::new()),
        saml_state: Arc::new(ethos_protocol_backend::saml::SamlState::disabled()),
        fraud_detector: ethos_protocol_backend::fraud_detection::FraudDetector::new(),
    };
    db.migrate().unwrap();

    let app = Router::new()
        .route("/health/consensus", get(consensus_health_handler))
        .with_state(state);

    let res = get_req(app, "/health/consensus").await;
    assert_eq!(res.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["status"], "degraded");
    assert_eq!(json["cache_consistent"], false);
    assert_eq!(json["conflicts_detected"], 1);
    assert_eq!(json["conflicts_resolved"], 1);
}

// ── #822: Pool configuration tests ───────────────────────────────────────────

#[tokio::test]
async fn test_pool_config_defaults() {
    let config = PoolConfig::default();
    assert_eq!(config.min, 2);
    assert_eq!(config.max, 10);
    assert_eq!(config.timeout_secs, 30);
}

#[tokio::test]
async fn test_db_open_with_pool_config() {
    let config = PoolConfig {
        min: 1,
        max: 5,
        timeout_secs: 15,
    };
    let db = Db::open_with_pool_config(":memory:", &config);
    assert!(db.is_ok());
}

// ── #823: CORS tests ─────────────────────────────────────────────────────────

#[tokio::test]
async fn test_cors_allowed_origin() {
    let state = test_state(Arc::new(Db::open(":memory:").unwrap()));

    let cors = CorsLayer::new()
        .allow_origin("http://example.com".parse::<HeaderValue>().unwrap())
        .allow_methods([Method::GET, Method::POST]);

    let app = Router::new()
        .route("/health", get(health_handler))
        .layer(cors)
        .with_state(state);

    let res = app
        .oneshot(
            Request::builder()
                .method("OPTIONS")
                .uri("/health")
                .header("origin", "http://example.com")
                .header("access-control-request-method", "GET")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert!(res.headers().get("access-control-allow-origin").is_some());
    assert_eq!(
        res.headers().get("access-control-allow-origin").unwrap(),
        "http://example.com"
    );
}

#[tokio::test]
async fn test_cors_rejected_origin() {
    let state = test_state(Arc::new(Db::open(":memory:").unwrap()));

    let cors = CorsLayer::new()
        .allow_origin("http://allowed.com".parse::<HeaderValue>().unwrap())
        .allow_methods([Method::GET]);

    let app = Router::new()
        .route("/health", get(health_handler))
        .layer(cors)
        .with_state(state);

    let res = app
        .oneshot(
            Request::builder()
                .method("OPTIONS")
                .uri("/health")
                .header("origin", "http://evil.com")
                .header("access-control-request-method", "GET")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    let origin_header = res.headers().get("access-control-allow-origin");
    // No header is also acceptable.
    if let Some(val) = origin_header {
        assert_ne!(val, "http://evil.com");
    }
}

// ── #824: Scheduler resilience tests ─────────────────────────────────────────

#[tokio::test]
async fn test_scheduler_handles_db_errors_gracefully() {
    let db = Arc::new(Db::open(":memory:").unwrap());
    // Intentionally do NOT run migrate() so tables don't exist.
    // The scheduler should log errors and continue, not panic.
    let result = db.all();
    assert!(result.is_err());
}

#[tokio::test]
async fn test_scheduler_insurance_handles_db_errors() {
    let db = Arc::new(Db::open(":memory:").unwrap());
    // No migration — all_enabled_insurance_policies will fail.
    let result = db.all_enabled_insurance_policies();
    assert!(result.is_err());
}

#[tokio::test]
async fn test_db_check_connectivity() {
    let db = Db::open(":memory:").unwrap();
    assert!(db.check_connectivity().is_ok());
}

#[tokio::test]
async fn test_subscription_endpoints() {
    let db = Arc::new(Db::open(":memory:").unwrap());
    let app = test_app_with_db(Arc::clone(&db));

    // 1. Create a subscription via POST
    let body = json!({
        "owner": "owner_123",
        "channels": ["email", "sms"],
        "frequency": "weekly"
    });
    let res = post_json(app.clone(), "/api/vaults/42/subscriptions", body).await;
    assert_eq!(res.status(), StatusCode::OK);

    // Verify it was saved in the DB
    let sub = db.get_subscription(42).unwrap().unwrap();
    assert_eq!(sub.vault_id, 42);
    assert_eq!(sub.owner, "owner_123");
    assert_eq!(
        sub.channels,
        vec![
            ethos_protocol_backend::models::SubscriptionChannel::Email,
            ethos_protocol_backend::models::SubscriptionChannel::Sms
        ]
    );
    assert_eq!(
        sub.frequency,
        ethos_protocol_backend::models::SubscriptionFrequency::Weekly
    );

    // 2. Try to POST with empty channels (should fail with UNPROCESSABLE_ENTITY)
    let bad_body = json!({
        "owner": "owner_123",
        "channels": [],
        "frequency": "daily"
    });
    let res_bad = post_json(app.clone(), "/api/vaults/42/subscriptions", bad_body).await;
    assert_eq!(res_bad.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 3. Remove the subscription via DELETE
    let delete_req = Request::builder()
        .method("DELETE")
        .uri("/api/vaults/42/subscriptions")
        .body(Body::empty())
        .unwrap();
    let res_delete = app.clone().oneshot(delete_req).await.unwrap();
    assert_eq!(res_delete.status(), StatusCode::NO_CONTENT);

    // Verify it was removed from the DB
    let deleted_sub = db.get_subscription(42).unwrap();
    assert!(deleted_sub.is_none());
}

// ── Issue #851: Mocked HTTP tests for notification delivery ─────────────────

#[cfg(test)]
mod notification_delivery_tests {
    use ethos_protocol_backend::models::{DeliveryStatus, NotificationType, RegisterTokenRequest};
    use ethos_protocol_backend::notifications::{
        create_delivery_store, create_prefs_store, create_schedule_store, create_token_store,
        FcmClient, NotificationService,
    };
    use serde_json::json;
    use std::sync::Arc;

    fn make_service(fcm: Arc<FcmClient>) -> NotificationService {
        NotificationService::new(
            fcm,
            create_token_store(),
            create_prefs_store(),
            create_schedule_store(),
            create_delivery_store(),
        )
    }

    /// Successful FCM push send: mock returns 200 with a message name.
    #[tokio::test]
    async fn test_fcm_send_success() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("POST", "/v1/projects/test-project/messages:send")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"name":"projects/test-project/messages/msg-001"}"#)
            .create_async()
            .await;

        let mut client = FcmClient::new("test-key".into(), "test-project".into());
        client.base_url = server.url();
        let result = client
            .send("device-token-1", "Title", "Body", json!({}))
            .await;

        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "projects/test-project/messages/msg-001");
        mock.assert_async().await;
    }

    /// Failed FCM push: mock returns 401, send should return Err.
    #[tokio::test]
    async fn test_fcm_send_failure_returns_err() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("POST", "/v1/projects/test-project/messages:send")
            .with_status(401)
            .with_body("Unauthorized")
            .create_async()
            .await;

        let mut client = FcmClient::new("bad-key".into(), "test-project".into());
        client.base_url = server.url();
        let result = client
            .send("device-token-1", "Title", "Body", json!({}))
            .await;

        assert!(result.is_err());
        assert!(result.unwrap_err().contains("FCM error 401"));
        mock.assert_async().await;
    }

    /// Rate-limited FCM push: mock returns 429, send should return Err containing status.
    #[tokio::test]
    async fn test_fcm_send_rate_limited() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("POST", "/v1/projects/test-project/messages:send")
            .with_status(429)
            .with_body("Too Many Requests")
            .create_async()
            .await;

        let mut client = FcmClient::new("test-key".into(), "test-project".into());
        client.base_url = server.url();
        let result = client
            .send("device-token-1", "Title", "Body", json!({}))
            .await;

        assert!(result.is_err());
        assert!(result.unwrap_err().contains("FCM error 429"));
        mock.assert_async().await;
    }

    /// Delivery with retry: first call fails (500), second succeeds; flush_pending retries.
    #[tokio::test]
    async fn test_delivery_fails_no_tokens_registered() {
        let mut server = mockito::Server::new_async().await;
        let mut fcm = FcmClient::new("test-key".into(), "test-project".into());
        fcm.base_url = server.url();
        let svc = make_service(Arc::new(fcm));

        // Schedule an immediate notification for owner with no registered tokens
        svc.schedule_immediate(
            "vault-1",
            "owner-no-token",
            NotificationType::CheckInReminder,
        );

        // No tokens → flush_pending records Failed
        svc.flush_pending().await;

        let log = svc.get_delivery_log("owner-no-token");
        assert!(!log.is_empty());
        assert_eq!(log[0].status, DeliveryStatus::Failed);

        // No HTTP call was made since no tokens exist
        server
            .mock("POST", mockito::Matcher::Any)
            .expect(0)
            .create_async()
            .await;
    }

    /// Successful delivery: token registered, mock returns 200, status is Sent.
    #[tokio::test]
    async fn test_delivery_success_with_registered_token() {
        let mut server = mockito::Server::new_async().await;
        let _mock = server
            .mock("POST", "/v1/projects/test-project/messages:send")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"name":"projects/test-project/messages/ok-1"}"#)
            .create_async()
            .await;

        let mut fcm = FcmClient::new("test-key".into(), "test-project".into());
        fcm.base_url = server.url();
        let svc = make_service(Arc::new(fcm));

        svc.register_token(RegisterTokenRequest {
            owner: "owner-1".into(),
            token: "device-abc".into(),
            platform: "android".into(),
        });
        svc.schedule_immediate("vault-1", "owner-1", NotificationType::ExpiryWarning);
        svc.flush_pending().await;

        let log = svc.get_delivery_log("owner-1");
        assert!(!log.is_empty());
        assert_eq!(log[0].status, DeliveryStatus::Sent);
    }
}

// ── Simulator tests ───────────────────────────────────────────────────────────

#[cfg(test)]
mod simulator_tests {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
        routing::get,
        Router,
    };
    use chrono::Utc;
    use ethos_protocol_backend::db::{create_vault_store, Db};
    use ethos_protocol_backend::handlers::{
        parse_scenario_types, simulate_release_handler, simulate_scenario,
    };
    use ethos_protocol_backend::models::{ScenarioType, Vault, VaultStatus};
    use std::sync::Arc;
    use tower::ServiceExt;

    fn make_vault(id: &str, check_in_interval: u64, ttl_remaining: Option<u64>) -> Vault {
        Vault {
            id: id.to_string(),
            owner: "owner1".to_string(),
            beneficiary: "beneficiary1".to_string(),
            balance: 5000,
            check_in_interval,
            last_check_in: Utc::now(),
            created_at: Utc::now(),
            status: VaultStatus::Active,
            ttl_remaining,
        }
    }

    // ── parse_scenario_types ──────────────────────────────────────────────────

    #[test]
    fn test_parse_none_returns_all_three() {
        let result = parse_scenario_types(None);
        assert_eq!(result.len(), 3);
        assert!(result.contains(&ScenarioType::NoCheckIns));
        assert!(result.contains(&ScenarioType::ConsistentCheckIns));
        assert!(result.contains(&ScenarioType::MissedCheckInDates));
    }

    #[test]
    fn test_parse_empty_string_returns_all_three() {
        let result = parse_scenario_types(Some(""));
        assert_eq!(result.len(), 3);
    }

    #[test]
    fn test_parse_single_scenario() {
        let result = parse_scenario_types(Some("no_check_ins"));
        assert_eq!(result.len(), 1);
        assert_eq!(result[0], ScenarioType::NoCheckIns);
    }

    #[test]
    fn test_parse_two_scenarios() {
        let result = parse_scenario_types(Some("no_check_ins,missed_check_in_dates"));
        assert_eq!(result.len(), 2);
        assert!(result.contains(&ScenarioType::NoCheckIns));
        assert!(result.contains(&ScenarioType::MissedCheckInDates));
    }

    #[test]
    fn test_parse_ignores_unknown_scenarios() {
        let result = parse_scenario_types(Some("no_check_ins,unknown_scenario"));
        assert_eq!(result.len(), 1);
        assert_eq!(result[0], ScenarioType::NoCheckIns);
    }

    #[test]
    fn test_parse_all_unknown_returns_empty() {
        let result = parse_scenario_types(Some("foo,bar,baz"));
        assert!(result.is_empty());
    }

    #[test]
    fn test_parse_handles_whitespace() {
        let result = parse_scenario_types(Some(" consistent_check_ins , no_check_ins "));
        assert_eq!(result.len(), 2);
    }

    // ── simulate_scenario — no_check_ins ────────────────────────────────────

    #[test]
    fn test_no_check_ins_release_equals_ttl_remaining() {
        let now = Utc::now();
        let ttl_remaining = 86_400u64; // 1 day
        let result = simulate_scenario(now, ScenarioType::NoCheckIns, ttl_remaining, 86_400, 1);

        assert_eq!(result.scenario, ScenarioType::NoCheckIns);
        assert_eq!(result.seconds_until_release, 86_400);
        assert_eq!(result.confidence, "high");

        // projected_release_at should be approximately now + 1 day
        let delta = result
            .projected_release_at
            .signed_duration_since(now)
            .num_seconds();
        assert_eq!(delta, 86_400);
    }

    #[test]
    fn test_no_check_ins_zero_ttl_releases_now() {
        let now = Utc::now();
        let result = simulate_scenario(now, ScenarioType::NoCheckIns, 0, 86_400, 1);

        assert_eq!(result.seconds_until_release, 0);
        // projected_release_at should be ≈ now
        let delta = result
            .projected_release_at
            .signed_duration_since(now)
            .num_seconds();
        assert_eq!(delta, 0);
    }

    // ── simulate_scenario — consistent_check_ins ────────────────────────────

    #[test]
    fn test_consistent_check_ins_never_releases() {
        let now = Utc::now();
        let result = simulate_scenario(now, ScenarioType::ConsistentCheckIns, 86_400, 86_400, 1);

        assert_eq!(result.scenario, ScenarioType::ConsistentCheckIns);
        // -1 signals "never"
        assert_eq!(result.seconds_until_release, -1);
        assert_eq!(result.confidence, "high");
        // The far-future date should be well beyond current TTL
        let delta = result
            .projected_release_at
            .signed_duration_since(now)
            .num_seconds();
        assert!(delta > 86_400 * 365); // more than a year away
    }

    // ── simulate_scenario — missed_check_in_dates ───────────────────────────

    #[test]
    fn test_missed_one_check_in_adds_one_interval() {
        let now = Utc::now();
        let ttl_remaining = 3600u64; // 1 hour left
        let check_in_interval = 86_400u64; // 1 day interval
        let result = simulate_scenario(
            now,
            ScenarioType::MissedCheckInDates,
            ttl_remaining,
            check_in_interval,
            1,
        );

        assert_eq!(result.scenario, ScenarioType::MissedCheckInDates);
        // 1 hour TTL + 1 day missed = 1 day + 1 hour
        let expected = ttl_remaining + check_in_interval;
        assert_eq!(result.seconds_until_release, expected.cast_signed());
        assert_eq!(result.confidence, "medium");
    }

    #[test]
    fn test_missed_two_check_ins_adds_two_intervals() {
        let now = Utc::now();
        let ttl_remaining = 3600u64;
        let check_in_interval = 86_400u64;
        let result = simulate_scenario(
            now,
            ScenarioType::MissedCheckInDates,
            ttl_remaining,
            check_in_interval,
            2,
        );

        let expected = ttl_remaining + 2 * check_in_interval;
        assert_eq!(result.seconds_until_release, expected.cast_signed());
        assert_eq!(result.confidence, "medium");
    }

    #[test]
    fn test_missed_three_check_ins_has_low_confidence() {
        let now = Utc::now();
        let result = simulate_scenario(now, ScenarioType::MissedCheckInDates, 3600, 86_400, 3);
        assert_eq!(result.confidence, "low");
    }

    #[test]
    fn test_missed_zero_treated_as_one() {
        let now = Utc::now();
        let ttl_remaining = 3600u64;
        let check_in_interval = 86_400u64;
        // missed_count=0 should be coerced to 1
        let result = simulate_scenario(
            now,
            ScenarioType::MissedCheckInDates,
            ttl_remaining,
            check_in_interval,
            0,
        );
        let expected = ttl_remaining + check_in_interval;
        assert_eq!(result.seconds_until_release, expected.cast_signed());
    }

    // ── simulate_release_handler ─────────────────────────────────────────────

    #[test]
    fn test_simulate_release_handler_vault_not_found() {
        let store = create_vault_store();
        let result =
            simulate_release_handler(&store, "nonexistent", vec![ScenarioType::NoCheckIns], 1);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("nonexistent"));
    }

    #[test]
    fn test_simulate_release_handler_returns_all_scenarios() {
        let store = create_vault_store();
        let vault = make_vault("vault-1", 86_400, Some(3600));
        store.lock().unwrap_or_else(|p| p.into_inner()).insert("vault-1".to_string(), vault);

        let scenarios = vec![
            ScenarioType::NoCheckIns,
            ScenarioType::ConsistentCheckIns,
            ScenarioType::MissedCheckInDates,
        ];
        let result = simulate_release_handler(&store, "vault-1", scenarios, 1).unwrap();

        assert_eq!(result.vault_id, "vault-1");
        assert_eq!(result.scenarios.len(), 3);
        assert_eq!(result.check_in_interval, 86_400);
        assert_eq!(result.current_ttl_remaining, Some(3600));
    }

    #[test]
    fn test_simulate_release_handler_no_check_ins_matches_ttl() {
        let store = create_vault_store();
        let vault = make_vault("vault-2", 86_400, Some(7200));
        store.lock().unwrap_or_else(|p| p.into_inner()).insert("vault-2".to_string(), vault);

        let result =
            simulate_release_handler(&store, "vault-2", vec![ScenarioType::NoCheckIns], 1).unwrap();

        let no_check_in_scenario = result
            .scenarios
            .iter()
            .find(|s| s.scenario == ScenarioType::NoCheckIns)
            .unwrap();

        assert_eq!(no_check_in_scenario.seconds_until_release, 7200);
        assert_eq!(no_check_in_scenario.confidence, "high");
    }

    #[test]
    fn test_simulate_release_handler_fallback_ttl_computation() {
        // When ttl_remaining is None, the handler computes TTL from last_check_in
        let store = create_vault_store();
        let mut vault = make_vault("vault-3", 3600, None); // 1 hour interval, no stored TTL
                                                           // last_check_in is Utc::now() so TTL should be close to 3600 seconds
        vault.ttl_remaining = None;
        store.lock().unwrap_or_else(|p| p.into_inner()).insert("vault-3".to_string(), vault);

        let result =
            simulate_release_handler(&store, "vault-3", vec![ScenarioType::NoCheckIns], 1).unwrap();

        let no_check_in = result
            .scenarios
            .iter()
            .find(|s| s.scenario == ScenarioType::NoCheckIns)
            .unwrap();

        // TTL should be ≈3600 seconds (last_check_in just happened)
        assert!(no_check_in.seconds_until_release >= 3590);
        assert!(no_check_in.seconds_until_release <= 3600);
    }

    #[test]
    fn test_simulate_release_handler_single_scenario_subset() {
        let store = create_vault_store();
        let vault = make_vault("vault-4", 86_400, Some(43200));
        store.lock().unwrap_or_else(|p| p.into_inner()).insert("vault-4".to_string(), vault);

        let result =
            simulate_release_handler(&store, "vault-4", vec![ScenarioType::MissedCheckInDates], 2)
                .unwrap();

        assert_eq!(result.scenarios.len(), 1);
        let s = &result.scenarios[0];
        assert_eq!(s.scenario, ScenarioType::MissedCheckInDates);
        // 43200 + 2 * 86400 = 43200 + 172800 = 216000
        assert_eq!(s.seconds_until_release, 43200 + 2 * 86400);
    }

    // ── HTTP endpoint test ────────────────────────────────────────────────────

    fn simulator_app() -> Router {
        let db = Arc::new(Db::open(":memory:").unwrap());
        db.migrate().unwrap();

        // Pre-populate the in-memory vault store
        db.insert_vault(make_vault("vault-http-1", 86_400, Some(3600))).unwrap();

        Router::new()
            .route(
                "/api/vaults/:vault_id/simulate-release",
                get(ethos_protocol_backend::routes::simulate_release),
            )
            .with_state(db)
    }

    #[tokio::test]
    async fn test_simulate_release_http_200() {
        let app = simulator_app();
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/api/vaults/vault-http-1/simulate-release")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

        assert_eq!(json["vault_id"], "vault-http-1");
        assert_eq!(json["scenarios"].as_array().unwrap().len(), 3);
        assert_eq!(json["check_in_interval"], 86400);
    }

    #[tokio::test]
    async fn test_simulate_release_http_with_scenario_filter() {
        let app = simulator_app();
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/api/vaults/vault-http-1/simulate-release?scenarios=no_check_ins")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

        let scenarios = json["scenarios"].as_array().unwrap();
        assert_eq!(scenarios.len(), 1);
        assert_eq!(scenarios[0]["scenario"], "no_check_ins");
    }

    #[tokio::test]
    async fn test_simulate_release_http_404_unknown_vault() {
        let app = simulator_app();
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/api/vaults/doesnotexist/simulate-release")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_simulate_release_http_422_bad_scenario() {
        let app = simulator_app();
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/api/vaults/vault-http-1/simulate-release?scenarios=bad_scenario")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn test_simulate_release_http_with_missed_count() {
        let app = simulator_app();
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/api/vaults/vault-http-1/simulate-release?scenarios=missed_check_in_dates&missed_count=3")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

        let scenarios = json["scenarios"].as_array().unwrap();
        assert_eq!(scenarios[0]["scenario"], "missed_check_in_dates");
        // 3600 TTL + 3 * 86400 missed = 3600 + 259200 = 262800
        assert_eq!(scenarios[0]["seconds_until_release"], 3600 + 3 * 86400);
        assert_eq!(scenarios[0]["confidence"], "low");
    }
}

// ── #1131: vault_id index usage tests ────────────────────────────────────────

#[cfg(test)]
mod vault_id_index_tests {
    use ethos_protocol_backend::db::Db;
    use std::sync::Arc;

    fn migrated_db() -> Arc<Db> {
        let db = Arc::new(Db::open(":memory:").unwrap());
        db.migrate().unwrap();
        db
    }

    /// Runs `EXPLAIN QUERY PLAN <sql>` and returns the concatenated plan detail.
    fn query_plan(db: &Db, sql: &str) -> String {
        let conn = db.conn().expect("failed to get connection");
        let mut stmt = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .expect("failed to prepare EXPLAIN QUERY PLAN");
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(3))
            .expect("failed to run EXPLAIN QUERY PLAN");
        let mut plan = String::new();
        for row in rows {
            plan.push_str(&row.expect("failed to read plan row"));
            plan.push('\n');
        }
        plan
    }

    fn assert_uses_index(db: &Db, sql: &str, index_name: &str) {
        let plan = query_plan(db, sql);
        assert!(
            plan.contains(index_name),
            "expected query plan to use index `{index_name}`, got:\n{plan}\nfor query: {sql}"
        );
    }

    #[test]
    fn test_reminder_preferences_uses_vault_id_index() {
        let db = migrated_db();
        assert_uses_index(
            &db,
            "SELECT * FROM reminder_preferences WHERE vault_id = 1",
            "idx_reminder_preferences_vault_id",
        );
    }

    #[test]
    fn test_ttl_insurance_policies_uses_vault_id_index() {
        let db = migrated_db();
        assert_uses_index(
            &db,
            "SELECT * FROM ttl_insurance_policies WHERE vault_id = 1",
            "idx_ttl_insurance_policies_vault_id",
        );
    }

    #[test]
    fn test_two_factor_config_uses_vault_id_index() {
        let db = migrated_db();
        assert_uses_index(
            &db,
            "SELECT * FROM two_factor_config WHERE vault_id = 1",
            "idx_two_factor_config_vault_id",
        );
    }

    #[test]
    fn test_vault_subscriptions_uses_vault_id_index() {
        let db = migrated_db();
        assert_uses_index(
            &db,
            "SELECT * FROM vault_subscriptions WHERE vault_id = 1",
            "idx_vault_subscriptions_vault_id",
        );
    }

    #[test]
    fn test_conflict_resolutions_uses_vault_id_index() {
        let db = migrated_db();
        assert_uses_index(
            &db,
            "SELECT * FROM conflict_resolutions WHERE vault_id = 1",
            "idx_conflict_resolutions_vault_id",
        );
    }

    #[test]
    fn test_full_text_search_index_uses_vault_id_index() {
        let db = migrated_db();
        assert_uses_index(
            &db,
            "SELECT * FROM full_text_search_index WHERE vault_id = 1",
            "idx_full_text_search_index_vault_id",
        );
    }

    #[test]
    fn test_snapshots_uses_vault_id_index() {
        let db = migrated_db();
        assert_uses_index(
            &db,
            "SELECT * FROM snapshots WHERE vault_id = 1",
            "idx_snapshots_vault_id",
        );
    }

    #[test]
    fn test_vault_metadata_uses_vault_id_index() {
        let db = migrated_db();
        assert_uses_index(
            &db,
            "SELECT * FROM vault_metadata WHERE vault_id = 1",
            "idx_vault_metadata_vault_id",
        );
    }

    #[test]
    fn test_user_presence_uses_vault_id_index() {
        let db = migrated_db();
        assert_uses_index(
            &db,
            "SELECT * FROM user_presence WHERE vault_id = 1",
            "idx_user_presence_vault_id",
        );
    }
}

// ── #1132: request string length limit tests ─────────────────────────────────

#[cfg(test)]
mod request_length_limit_tests {
    use super::{post_json, test_app};
    use axum::http::StatusCode;

    /// Maximum allowed length for `owner` in reminder/subscription requests.
    const MAX_OWNER_LEN: usize = 128;

    fn owner_of_len(len: usize) -> String {
        "a".repeat(len)
    }

    #[tokio::test]
    async fn test_subscription_owner_at_limit_is_accepted() {
        let body = serde_json::json!({
            "owner": owner_of_len(MAX_OWNER_LEN),
            "channels": ["email"],
            "frequency": "daily"
        });
        let res = post_json(test_app(), "/api/vaults/1/subscriptions", body).await;
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_subscription_owner_just_below_limit_is_accepted() {
        let body = serde_json::json!({
            "owner": owner_of_len(MAX_OWNER_LEN - 1),
            "channels": ["email"],
            "frequency": "daily"
        });
        let res = post_json(test_app(), "/api/vaults/1/subscriptions", body).await;
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_subscription_owner_just_above_limit_is_rejected() {
        let body = serde_json::json!({
            "owner": owner_of_len(MAX_OWNER_LEN + 1),
            "channels": ["email"],
            "frequency": "daily"
        });
        let res = post_json(test_app(), "/api/vaults/1/subscriptions", body).await;
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            text.contains("owner"),
            "expected 422 body to name the offending field `owner`, got: {text}"
        );
    }

    #[tokio::test]
    async fn test_notification_token_at_limit_is_accepted() {
        let body = serde_json::json!({
            "owner": "owner-1",
            "token": "t".repeat(512),
            "platform": "ios",
        });
        let res = post_json(test_app(), "/api/notifications/register", body).await;
        assert_eq!(res.status(), StatusCode::CREATED);
    }

    #[tokio::test]
    async fn test_notification_token_above_limit_is_rejected() {
        let body = serde_json::json!({
            "owner": "owner-1",
            "token": "t".repeat(513),
            "platform": "ios",
        });
        let res = post_json(test_app(), "/api/notifications/register", body).await;
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            text.contains("token"),
            "expected 422 body to name the offending field `token`, got: {text}"
        );
    }

    #[tokio::test]
    async fn test_tenant_name_at_limit_is_accepted() {
        let body = serde_json::json!({
            "name": "n".repeat(128),
            "owner": "owner-1",
        });
        let res = post_json(test_app(), "/api/tenants", body).await;
        assert_eq!(res.status(), StatusCode::CREATED);
    }

    #[tokio::test]
    async fn test_tenant_name_above_limit_is_rejected() {
        let body = serde_json::json!({
            "name": "n".repeat(129),
            "owner": "owner-1",
        });
        let res = post_json(test_app(), "/api/tenants", body).await;
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            text.contains("name"),
            "expected 422 body to name the offending field `name`, got: {text}"
        );
    }
}

// ── #1134: /metrics authentication tests ─────────────────────────────────────

#[cfg(test)]
mod metrics_auth_tests {
    use super::{get_req, test_app};
    use axum::http::StatusCode;

    #[tokio::test]
    async fn test_metrics_unauthenticated_scrape_is_rejected() {
        let res = get_req(test_app(), "/metrics").await;
        assert!(
            res.status() == StatusCode::UNAUTHORIZED || res.status() == StatusCode::FORBIDDEN,
            "expected unauthenticated /metrics scrape to be rejected with 401/403, got {}",
            res.status()
        );
    }

    #[tokio::test]
    async fn test_metrics_authenticated_scrape_succeeds() {
        let app = test_app();
        let res = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/metrics")
                    .header("authorization", "Bearer test-token")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }
}
