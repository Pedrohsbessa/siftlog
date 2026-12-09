use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Serialize;
use serde_json::Value;
use siftlog_core::pricing::PricingProfile;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;

use crate::ndjson::map_to_log_event_light;
use crate::proxy::auth::{ApiKey, extract_api_key};
use crate::proxy::metrics::ProxyMetrics;
use crate::proxy::pipeline::{IncomingRecord, IngestBatch};

#[derive(Clone)]
pub(crate) struct HttpState {
    pub ingest_tx: mpsc::Sender<IngestBatch>,
    pub queue_capacity: usize,
    pub max_line_bytes: usize,
    pub metrics: Arc<ProxyMetrics>,
    pub pricing: Arc<PricingProfile>,
    pub api_key: Option<Arc<ApiKey>>,
}

#[derive(Serialize)]
struct IngestAck {
    accepted_events: usize,
    malformed_lines: u64,
}

#[derive(Serialize)]
struct ErrorBody {
    error: &'static str,
    message: &'static str,
}

#[derive(Serialize)]
struct HealthBody {
    status: &'static str,
    queue_capacity: usize,
    queue_available_permits: usize,
}

pub(crate) fn build_router(state: HttpState, max_body_bytes: usize) -> Router {
    let ingest_routes = Router::new()
        .route("/v1/logs", post(ingest_logs))
        .route("/api/v2/logs", post(ingest_logs))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_api_key,
        ));

    Router::new()
        .merge(ingest_routes)
        .route("/healthz", get(healthz))
        .route("/metrics", get(prometheus_metrics))
        .layer(DefaultBodyLimit::max(max_body_bytes))
        .with_state(state)
}

async fn require_api_key(State(state): State<HttpState>, req: Request, next: Next) -> Response {
    let Some(expected) = state.api_key.as_deref() else {
        return next.run(req).await;
    };

    let authorized = extract_api_key(req.headers()).is_some_and(|token| expected.matches(token));
    if authorized {
        return next.run(req).await;
    }

    state.metrics.auth_failures.fetch_add(1, Ordering::Relaxed);
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        axum::Json(ErrorBody {
            error: "unauthorized",
            message: "API key ausente ou invalida (use Authorization: Bearer ou DD-API-KEY)",
        }),
    )
        .into_response();
    resp.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer realm=\"siftlog\""),
    );
    resp
}

async fn healthz(State(state): State<HttpState>) -> impl IntoResponse {
    let body = HealthBody {
        status: "ok",
        queue_capacity: state.queue_capacity,
        queue_available_permits: state.ingest_tx.capacity(),
    };
    (StatusCode::OK, axum::Json(body))
}

async fn prometheus_metrics(State(state): State<HttpState>) -> Response {
    let rendered = state.metrics.render_prometheus(&state.pricing);
    let mut response = (StatusCode::OK, rendered).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    response
}

async fn ingest_logs(State(state): State<HttpState>, body: Bytes) -> Response {
    let Ok(text) = std::str::from_utf8(&body) else {
        state
            .metrics
            .malformed_lines
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(ErrorBody {
                error: "invalid_utf8",
                message: "payload deve ser UTF-8 valido",
            }),
        )
            .into_response();
    };

    let (batch, malformed) = parse_payload(text, state.max_line_bytes);
    if malformed > 0 {
        state
            .metrics
            .malformed_lines
            .fetch_add(malformed, Ordering::Relaxed);
    }

    if batch.is_empty() {
        if malformed > 0 {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(ErrorBody {
                    error: "invalid_payload",
                    message: "nenhum objeto de log JSON valido encontrado no payload",
                }),
            )
                .into_response();
        }
        return (
            StatusCode::ACCEPTED,
            axum::Json(IngestAck {
                accepted_events: 0,
                malformed_lines: 0,
            }),
        )
            .into_response();
    }

    let accepted_events = batch.len();
    match state.ingest_tx.try_send(batch) {
        Ok(()) => (
            StatusCode::ACCEPTED,
            axum::Json(IngestAck {
                accepted_events,
                malformed_lines: malformed,
            }),
        )
            .into_response(),
        Err(TrySendError::Full(_)) => {
            state
                .metrics
                .backpressure_rejections
                .fetch_add(1, Ordering::Relaxed);
            let mut resp = (
                StatusCode::TOO_MANY_REQUESTS,
                axum::Json(ErrorBody {
                    error: "queue_full",
                    message: "backpressure ativo; tente novamente em instantes",
                }),
            )
                .into_response();
            resp.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
            resp
        }
        Err(TrySendError::Closed(_)) => (
            StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(ErrorBody {
                error: "shutting_down",
                message: "proxy em processo de desligamento",
            }),
        )
            .into_response(),
    }
}

fn parse_payload(text: &str, max_line_bytes: usize) -> (IngestBatch, u64) {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return (Vec::new(), 0);
    }

    if trimmed.starts_with('[') {
        return parse_json_array(trimmed, max_line_bytes);
    }

    let mut batch = Vec::new();
    let mut malformed = 0_u64;
    for raw_line in trimmed.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.len() > max_line_bytes {
            malformed += 1;
            continue;
        }
        match serde_json::from_str::<Value>(line) {
            Ok(Value::Object(map)) => {
                let event = map_to_log_event_light(&map, line.len());
                batch.push(IncomingRecord {
                    raw_json: line.as_bytes().to_vec(),
                    event,
                });
            }
            _ => malformed += 1,
        }
    }
    (batch, malformed)
}

fn parse_json_array(text: &str, max_line_bytes: usize) -> (IngestBatch, u64) {
    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(text) else {
        return (Vec::new(), 1);
    };

    let mut batch = Vec::with_capacity(items.len());
    let mut malformed = 0_u64;

    for item in items {
        let Value::Object(map) = item else {
            malformed += 1;
            continue;
        };
        let Ok(raw_json) = serde_json::to_vec(&map) else {
            malformed += 1;
            continue;
        };
        if raw_json.len() > max_line_bytes {
            malformed += 1;
            continue;
        }
        let event = map_to_log_event_light(&map, raw_json.len());
        batch.push(IncomingRecord { raw_json, event });
    }

    (batch, malformed)
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::Request;
    use siftlog_core::pricing::Vendor;
    use tower::ServiceExt;

    use super::*;

    #[tokio::test]
    async fn returns_429_with_retry_after_when_queue_is_full() {
        let (tx, _rx) = mpsc::channel(1);
        // Preenche a fila de capacidade 1 antes da requisição HTTP
        tx.try_send(Vec::new()).unwrap();

        let metrics = Arc::new(ProxyMetrics::default());
        let app = build_router(
            HttpState {
                ingest_tx: tx,
                queue_capacity: 1,
                max_line_bytes: 1024,
                metrics: Arc::clone(&metrics),
                pricing: Arc::new(PricingProfile::for_vendor(Vendor::Datadog)),
                api_key: None,
            },
            4096,
        );

        let req = Request::builder()
            .method("POST")
            .uri("/v1/logs")
            .body(Body::from(
                r#"{"service":"api","level":"INFO","message":"hello"}"#,
            ))
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            resp.headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
        assert_eq!(metrics.snapshot().backpressure_rejections, 1);
    }
}
