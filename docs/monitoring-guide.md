# Monitoring Guide

This guide ties together contract health, API availability, and error-rate
monitoring across `backend/src/metrics.rs`, `backend/src/custom_metrics.rs`,
and the on-chain `ttl_vault` event streams, so operators can detect issues
before users report them.

## Architecture

```
 backend API (metrics.rs, custom_metrics.rs) ──> /metrics (Prometheus text)
                                                        │
                                                        ▼
                                                  Prometheus
                                                 (monitoring/prometheus.yml)
                                                        │
                                            ┌───────────┴───────────┐
                                            ▼                       ▼
                                        Grafana                Alertmanager
                                  (monitoring/grafana-*.json)  (monitoring/alert_rules.yml)
```

## 1. Prometheus metrics collection

The backend exposes metrics in Prometheus text-exposition format via the
`Metrics::render()` / custom metrics registry in `backend/src/metrics.rs` and
`backend/src/custom_metrics.rs`. Key series:

| Metric | Source | Meaning |
|---|---|---|
| `ethos_protocol_vaults_total` | metrics.rs | Counter of vaults created |
| `ethos_protocol_checkins_total` | metrics.rs | Counter of check-ins |
| `ethos_protocol_releases_total` | metrics.rs | Counter of vault releases |
| `ethos_protocol_active_vaults` | metrics.rs | Gauge of currently active vaults |
| `ethos_protocol_request_errors_total` | metrics.rs | Counter of API request errors |
| `ethos_protocol_http_requests_total` | metrics.rs | Counter of all API requests |
| `ethos_protocol_contract_paused` | metrics.rs | Gauge, 1 if contract is paused |
| `ethos_protocol_credential_lifecycle_transitions_total` | custom_metrics.rs | Counter of credential lifecycle state transitions |
| `ethos_protocol_credential_lifecycle_errors_total` | custom_metrics.rs | Counter of failed lifecycle transitions |
| `ethos_protocol_contract_upgrade_events_total` | metrics.rs | Counter of on-chain `upgrade()` events observed |
| `ethos_protocol_http_request_duration_seconds` | custom_metrics.rs | Histogram of API latency |

### Scrape configuration and authentication

`/metrics` is **not** publicly accessible. The backend requires a bearer token
on every scrape request; unauthenticated requests receive `401 Unauthorized`
and no metric data. The token is read from the `METRICS_AUTH_TOKEN`
environment variable at startup (if it is unset, the endpoint rejects all
requests rather than falling back to open access).

- Endpoint: `GET /metrics` on the main backend listener (`BACKEND_HOST` /
  `BACKEND_PORT`, default port `8080`).
- Required header: `Authorization: Bearer <METRICS_AUTH_TOKEN>`.
- The token should be a long random value (e.g. `openssl rand -hex 32`) and
  shared only with the Prometheus instance that scrapes it.

Example `scrape_config` (this is what `monitoring/prometheus.yml` uses):

```yaml
scrape_configs:
  - job_name: ethos-backend
    metrics_path: /metrics
    scheme: http
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/metrics_token
    static_configs:
      - targets: ['${BACKEND_HOST}:${BACKEND_PORT}']
```

`credentials_file` should contain the same value as `METRICS_AUTH_TOKEN` and
be readable only by the Prometheus user (e.g. `chmod 600`). If you prefer not
to mount a file, use `credentials:` with the token inline, or supply it via
Prometheus's `--enable-feature=expand-external-labels` / environment
substitution in your deployment tooling.

To start local collection:

```bash
export METRICS_AUTH_TOKEN="$(openssl rand -hex 32)"
echo "$METRICS_AUTH_TOKEN" > /etc/prometheus/metrics_token
prometheus --config.file=monitoring/prometheus.yml
```

Set `BACKEND_HOST`, `BACKEND_PORT`, and `DEPLOY_ENV` in the environment before
starting Prometheus, or edit the static targets directly in
`monitoring/prometheus.yml`. The backend must be started with the same
`METRICS_AUTH_TOKEN` value.

To verify the endpoint is protected:

```bash
# Unauthenticated scrape must be rejected
curl -i http://localhost:8080/metrics            # -> 401 Unauthorized

# Authenticated scrape returns Prometheus text exposition
curl -H "Authorization: Bearer $METRICS_AUTH_TOKEN" http://localhost:8080/metrics
```

## 2. Grafana dashboards

Import the following dashboards (Grafana > Dashboards > Import > Upload JSON):

- `monitoring/grafana-dashboard-vault-activity.json` — vault creation rate,
  active vault count, check-in and release rates, contract paused state.
- `monitoring/grafana-dashboard-credential-lifecycle.json` — credential
  lifecycle transition/error rates, HTTP error rate, and API latency
  percentiles (p50/p95/p99), covering the "error trends" requirement.

Point the Grafana datasource at the same Prometheus instance configured in
step 1.

## 3. Alerting rules

`monitoring/alert_rules.yml` defines the following alerts, loaded by
Prometheus via `rule_files` and routed through Alertmanager:

- `EthosApiDown` — API has not been scraped successfully for 1 minute.
- `EthosHighErrorRate` — API error rate above 5% for 5 minutes.
- `EthosHighApiLatencyP99` — p99 API latency above 2s for 5 minutes.
- `EthosContractPaused` — the `ttl_vault` contract has been paused for 1 minute.
- `EthosContractUpgradeInProgress` — an `upgrade()` event was observed
  on-chain in the last 10 minutes.
- `EthosCredentialLifecycleAnomalies` — more than 10 credential lifecycle
  transition errors in 15 minutes.

Each alert's `annotations.runbook` links to the matching section of
[`docs/runbook-alerts.md`](./runbook-alerts.md).

## 4. Wiring an Alertmanager

Point Prometheus at an Alertmanager instance (see the `alerting:` block in
`monitoring/prometheus.yml`) and configure receivers (Slack/PagerDuty/email)
per your organization's on-call tooling. This guide does not prescribe a
specific receiver so it stays portable across environments.

## 5. Runbook

See [`docs/runbook-alerts.md`](./runbook-alerts.md) for the step-by-step
response for each alert above.
