use std::io::Read as _;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use flate2::read::GzDecoder;
use serde::Serialize;
use serde_json::Value;
use siftlog_core::pricing::PricingProfile;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;

use crate::ndjson::map_to_log_event_light;
use crate::otlp::{
    decode_otlp_logs_json, decode_otlp_logs_protobuf, decode_otlp_traces_json,
    decode_otlp_traces_protobuf,
};
use crate::proxy::auth::{ApiKey, extract_api_key};
use crate::proxy::metrics::ProxyMetrics;
use crate::proxy::pipeline::{IncomingRecord, IngestBatch, PolicyReloader};
use crate::proxy::traces::SpanBatch;

#[derive(Clone)]
pub(crate) struct HttpState {
    pub ingest_tx: mpsc::Sender<IngestBatch>,
    pub trace_tx: mpsc::Sender<SpanBatch>,
    pub reloader: PolicyReloader,
    pub queue_capacity: usize,
    pub max_line_bytes: usize,
    pub max_decompressed_bytes: usize,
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

#[derive(Serialize)]
struct ReloadAck {
    status: &'static str,
    generation: u64,
    services: usize,
}

#[derive(Serialize)]
struct DynamicErrorBody {
    error: &'static str,
    message: String,
}

pub(crate) fn build_router(state: HttpState, max_body_bytes: usize) -> Router {
    let protected_routes = Router::new()
        .route("/v1/logs", post(ingest_logs))
        .route("/api/v2/logs", post(ingest_logs))
        .route("/v1/traces", post(ingest_traces))
        .route("/admin/reload", post(reload_policy))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_api_key,
        ));

    Router::new()
        .merge(protected_routes)
        .route("/healthz", get(healthz))
        .route("/livez", get(livez))
        .route("/readyz", get(readyz))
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

async fn livez() -> impl IntoResponse {
    (
        StatusCode::OK,
        axum::Json(serde_json::json!({"status": "alive"})),
    )
}

async fn readyz(State(state): State<HttpState>) -> impl IntoResponse {
    let available = state.ingest_tx.capacity();
    let ready = available > 0 && !state.ingest_tx.is_closed();
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let body = HealthBody {
        status: if ready { "ready" } else { "overloaded" },
        queue_capacity: state.queue_capacity,
        queue_available_permits: available,
    };
    (status, axum::Json(body))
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

async fn reload_policy(State(state): State<HttpState>) -> Response {
    match state.reloader.reload_from_disk().await {
        Ok(outcome) => (
            StatusCode::OK,
            axum::Json(ReloadAck {
                status: "reloaded",
                generation: outcome.generation,
                services: outcome.services_count,
            }),
        )
            .into_response(),
        Err(message) => (
            StatusCode::BAD_REQUEST,
            axum::Json(DynamicErrorBody {
                error: "reload_failed",
                message,
            }),
        )
            .into_response(),
    }
}

async fn ingest_logs(State(state): State<HttpState>, headers: HeaderMap, body: Bytes) -> Response {
    let raw_bytes = match decode_request_body(&headers, &body, &state) {
        Ok(decoded) => decoded,
        Err(resp) => return resp,
    };

    if is_protobuf_content(&headers) {
        return ingest_otlp_logs_protobuf(&state, &raw_bytes);
    }

    let Ok(text) = std::str::from_utf8(&raw_bytes) else {
        state
            .metrics
            .malformed_lines
            .fetch_add(1, Ordering::Relaxed);
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_utf8",
            "payload deve ser UTF-8 valido",
        );
    };

    // Auto-detecção OTLP/HTTP JSON (`{"resourceLogs": [...]}`)
    if let Some(otlp_batch) = try_parse_otlp_logs_json(text) {
        return enqueue_otlp_logs(&state, otlp_batch, false);
    }

    let (batch, malformed) = parse_payload(text, state.max_line_bytes);
    if malformed > 0 {
        state
            .metrics
            .malformed_lines
            .fetch_add(malformed, Ordering::Relaxed);
    }

    if batch.is_empty() {
        return if malformed > 0 {
            json_error(
                StatusCode::BAD_REQUEST,
                "invalid_payload",
                "nenhum objeto de log JSON valido encontrado no payload",
            )
        } else {
            (
                StatusCode::ACCEPTED,
                axum::Json(IngestAck {
                    accepted_events: 0,
                    malformed_lines: 0,
                }),
            )
                .into_response()
        };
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
        Err(TrySendError::Full(_)) => backpressure_response(&state),
        Err(TrySendError::Closed(_)) => json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "shutting_down",
            "proxy em processo de desligamento",
        ),
    }
}

async fn ingest_traces(
    State(state): State<HttpState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let raw_bytes = match decode_request_body(&headers, &body, &state) {
        Ok(decoded) => decoded,
        Err(resp) => return resp,
    };

    let protobuf = is_protobuf_content(&headers);
    let spans = if protobuf {
        decode_otlp_traces_protobuf(&raw_bytes)
    } else {
        decode_otlp_traces_json(&raw_bytes)
    };

    let Ok(spans) = spans else {
        state
            .metrics
            .malformed_lines
            .fetch_add(1, Ordering::Relaxed);
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_otlp_traces",
            "falha ao decodificar ExportTraceServiceRequest (Protobuf ou OTLP JSON)",
        );
    };

    if spans.is_empty() {
        return otlp_ok_response(protobuf);
    }

    match state.trace_tx.try_send(spans) {
        Ok(()) => otlp_ok_response(protobuf),
        Err(TrySendError::Full(_)) => backpressure_response(&state),
        Err(TrySendError::Closed(_)) => json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "shutting_down",
            "proxy em processo de desligamento",
        ),
    }
}

fn ingest_otlp_logs_protobuf(state: &HttpState, raw_bytes: &[u8]) -> Response {
    let Ok(decoded) = decode_otlp_logs_protobuf(raw_bytes) else {
        state
            .metrics
            .malformed_lines
            .fetch_add(1, Ordering::Relaxed);
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_otlp_protobuf",
            "falha ao decodificar ExportLogsServiceRequest em Protobuf",
        );
    };
    let batch: IngestBatch = decoded
        .into_iter()
        .map(|(raw_json, event)| IncomingRecord { raw_json, event })
        .collect();
    enqueue_otlp_logs(state, batch, true)
}

fn try_parse_otlp_logs_json(text: &str) -> Option<IngestBatch> {
    let trimmed = text.trim();
    if !trimmed.starts_with('{') || !trimmed.contains("\"resourceLogs\"") {
        return None;
    }
    let Value::Object(map) = serde_json::from_str::<Value>(trimmed).ok()? else {
        return None;
    };
    if !map.contains_key("resourceLogs") {
        return None;
    }
    let batch = decode_otlp_logs_json(&map)
        .into_iter()
        .map(|(raw_json, event)| IncomingRecord { raw_json, event })
        .collect();
    Some(batch)
}

fn enqueue_otlp_logs(state: &HttpState, batch: IngestBatch, protobuf: bool) -> Response {
    let count = batch.len() as u64;
    if count == 0 {
        return otlp_ok_response(protobuf);
    }
    match state.ingest_tx.try_send(batch) {
        Ok(()) => {
            state
                .metrics
                .otlp_logs_events
                .fetch_add(count, Ordering::Relaxed);
            otlp_ok_response(protobuf)
        }
        Err(TrySendError::Full(_)) => backpressure_response(state),
        Err(TrySendError::Closed(_)) => json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "shutting_down",
            "proxy em processo de desligamento",
        ),
    }
}

fn decode_request_body<'a>(
    headers: &HeaderMap,
    body: &'a Bytes,
    state: &HttpState,
) -> Result<std::borrow::Cow<'a, [u8]>, Response> {
    match decode_content_encoding(headers, body, state.max_decompressed_bytes) {
        Ok(decoded) => Ok(decoded),
        Err(DecodeBodyError::DecompressedTooLarge) => {
            state
                .metrics
                .malformed_lines
                .fetch_add(1, Ordering::Relaxed);
            Err(json_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "decompressed_payload_too_large",
                "payload descomprimido excedeu o limite anti-Zip-Bomb",
            ))
        }
        Err(DecodeBodyError::InvalidGzip) => {
            state
                .metrics
                .malformed_lines
                .fetch_add(1, Ordering::Relaxed);
            Err(json_error(
                StatusCode::BAD_REQUEST,
                "invalid_gzip",
                "falha ao descomprimir corpo Content-Encoding: gzip",
            ))
        }
        Err(DecodeBodyError::UnsupportedEncoding) => Err(json_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_content_encoding",
            "Content-Encoding suportado: identity ou gzip",
        )),
    }
}

fn backpressure_response(state: &HttpState) -> Response {
    state
        .metrics
        .backpressure_rejections
        .fetch_add(1, Ordering::Relaxed);
    let mut resp = json_error(
        StatusCode::TOO_MANY_REQUESTS,
        "queue_full",
        "backpressure ativo; tente novamente em instantes",
    );
    resp.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    resp
}

fn is_protobuf_content(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            let media = ct.split(';').next().unwrap_or("").trim();
            media.eq_ignore_ascii_case("application/x-protobuf")
                || media.eq_ignore_ascii_case("application/protobuf")
        })
}

fn otlp_ok_response(protobuf: bool) -> Response {
    if protobuf {
        let mut resp = (StatusCode::OK, Vec::<u8>::new()).into_response();
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-protobuf"),
        );
        resp
    } else {
        let mut resp = (StatusCode::OK, "{}").into_response();
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        resp
    }
}

fn json_error(status: StatusCode, error: &'static str, message: &'static str) -> Response {
    (status, axum::Json(ErrorBody { error, message })).into_response()
}

enum DecodeBodyError {
    DecompressedTooLarge,
    InvalidGzip,
    UnsupportedEncoding,
}

fn decode_content_encoding<'a>(
    headers: &HeaderMap,
    body: &'a Bytes,
    max_decompressed_bytes: usize,
) -> Result<std::borrow::Cow<'a, [u8]>, DecodeBodyError> {
    let Some(enc_val) = headers.get(header::CONTENT_ENCODING) else {
        return Ok(std::borrow::Cow::Borrowed(body.as_ref()));
    };
    let Ok(enc) = enc_val.to_str() else {
        return Err(DecodeBodyError::UnsupportedEncoding);
    };
    let trimmed = enc.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("identity") {
        return Ok(std::borrow::Cow::Borrowed(body.as_ref()));
    }
    if !trimmed.eq_ignore_ascii_case("gzip") && !trimmed.eq_ignore_ascii_case("x-gzip") {
        return Err(DecodeBodyError::UnsupportedEncoding);
    }

    let limit = (max_decompressed_bytes as u64).saturating_add(1);
    let mut decoder = GzDecoder::new(body.as_ref()).take(limit);
    let mut out = Vec::with_capacity(body.len().saturating_mul(2).min(max_decompressed_bytes));
    decoder
        .read_to_end(&mut out)
        .map_err(|_| DecodeBodyError::InvalidGzip)?;

    if out.len() > max_decompressed_bytes {
        return Err(DecodeBodyError::DecompressedTooLarge);
    }
    Ok(std::borrow::Cow::Owned(out))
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
        let (trace_tx, _trace_rx) = mpsc::channel(1);
        let (ctrl_tx, _ctrl_rx) = mpsc::channel(4);
        // Preenche a fila de capacidade 1 antes da requisição HTTP
        tx.try_send(Vec::new()).unwrap();

        let metrics = Arc::new(ProxyMetrics::default());
        let app = build_router(
            HttpState {
                ingest_tx: tx,
                trace_tx,
                reloader: PolicyReloader::new(None, ctrl_tx, Arc::clone(&metrics)),
                queue_capacity: 1,
                max_line_bytes: 1024,
                max_decompressed_bytes: 16 * 1024,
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

    #[tokio::test]
    async fn livez_stays_200_while_readyz_reports_503_when_queue_is_saturated() {
        let (tx, _rx) = mpsc::channel(1);
        let (trace_tx, _trace_rx) = mpsc::channel(1);
        let (ctrl_tx, _ctrl_rx) = mpsc::channel(4);
        let metrics = Arc::new(ProxyMetrics::default());

        let app = build_router(
            HttpState {
                ingest_tx: tx.clone(),
                trace_tx,
                reloader: PolicyReloader::new(None, ctrl_tx, Arc::clone(&metrics)),
                queue_capacity: 1,
                max_line_bytes: 1024,
                max_decompressed_bytes: 16 * 1024,
                metrics,
                pricing: Arc::new(PricingProfile::for_vendor(Vendor::Datadog)),
                api_key: ApiKey::new("secret").map(Arc::new),
            },
            4096,
        );

        // Com fila livre: /livez e /readyz retornam 200 mesmo com API Key ativa
        let ready_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ready_ok.status(), StatusCode::OK);

        // Satura a fila: /livez continua 200 (sem reiniciar pod), /readyz retorna 503 (remove do pool)
        tx.try_send(Vec::new()).unwrap();
        let live_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/livez")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(live_ok.status(), StatusCode::OK);

        let ready_busy = app
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ready_busy.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}
