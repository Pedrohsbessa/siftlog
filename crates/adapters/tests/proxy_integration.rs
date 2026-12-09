#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, Response, StatusCode};
use http_body_util::BodyExt;
use prost::Message as _;
use serde_json::{Value, json};
use siftlog_adapters::archive::{
    ArchiveConfig, ReplayQuery, RetentionPolicy, S3ArchiveConfig, load_manifest, replay_archive,
};
use siftlog_adapters::ndjson::DEFAULT_MAX_LINE_BYTES;
use siftlog_adapters::otlp::proto::{
    AnyValue, AnyValueKind, ExportLogsServiceRequest, ExportTraceServiceRequest, KeyValue,
    LogRecord, Resource, ResourceLogs, ResourceSpans, ScopeLogs, ScopeSpans, Span, Status,
};
use siftlog_adapters::policy_config::load_policy_file;
use siftlog_adapters::proxy::auth::ApiKey;
use siftlog_adapters::proxy::pipeline::UpstreamFormat;
use siftlog_adapters::proxy::{InMemoryProxy, ProxyConfig, ProxyError, build_in_memory_proxy};
use siftlog_core::pricing::{PricingProfile, Vendor};
use siftlog_core::reducer::ReducerConfig;
use siftlog_core::spike::SpikeConfig;
use siftlog_core::trace::TraceSamplerConfig;
use tower::ServiceExt;

async fn send(proxy: &InMemoryProxy, method: &str, uri: &str, body: Body) -> Response<Body> {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .body(body)
        .unwrap();
    proxy.router().unwrap().oneshot(req).await.unwrap()
}

fn decode_batches(batches: &[Vec<u8>]) -> Vec<Value> {
    let mut items = Vec::new();
    for raw in batches {
        let text = String::from_utf8_lossy(raw);
        let trimmed = text.trim();
        if trimmed.starts_with('[') {
            if let Value::Array(arr) = serde_json::from_str::<Value>(trimmed).unwrap() {
                items.extend(arr);
            }
        } else {
            for line in trimmed.lines() {
                if !line.trim().is_empty() {
                    items.push(serde_json::from_str(line).unwrap());
                }
            }
        }
    }
    items
}

#[tokio::test]
async fn forwards_reduced_ndjson_and_datadog_array_and_flushes_on_graceful_shutdown() {
    let proxy = build_in_memory_proxy(ProxyConfig {
        reducer: ReducerConfig {
            window_ms: 60_000,
            ..Default::default()
        },
        pricing: PricingProfile::for_vendor(Vendor::Datadog),
        drop_attributes: vec!["docker_labels".to_owned()],
        upstream_format: UpstreamFormat::Ndjson,
        batch_flush_interval: Duration::from_millis(50),
        ..Default::default()
    })
    .unwrap();

    // 1. Healthcheck responde 200 OK
    assert_eq!(
        send(&proxy, "GET", "/healthz", Body::empty())
            .await
            .status(),
        StatusCode::OK
    );

    // 2. Envia 50 logs INFO repetitivos como JSON Array (formato Datadog /api/v2/logs)
    let datadog_batch: Vec<Value> = (0..50)
        .map(|i| {
            json!({
                "service": "saker-e2e-api",
                "level": "INFO",
                "message": format!("GET /api/health status=200 latency={i}ms"),
                "docker_labels": { "huge": "metadata" }
            })
        })
        .collect();
    let dd_resp = send(
        &proxy,
        "POST",
        "/api/v2/logs",
        Body::from(serde_json::to_vec(&datadog_batch).unwrap()),
    )
    .await;
    assert_eq!(dd_resp.status(), StatusCode::ACCEPTED);

    // 3. Envia 3 logs ERROR como NDJSON para /v1/logs
    let ndjson_body = (0..3)
        .map(|i| {
            json!({
                "service": "saker-grpc",
                "level": "ERROR",
                "message": format!("gRPC call failed attempt={i}"),
                "docker_labels": { "strip": "me" }
            })
            .to_string()
        })
        .collect::<Vec<_>>()
        .join("\n");
    let ndjson_resp = send(&proxy, "POST", "/v1/logs", Body::from(ndjson_body)).await;
    assert_eq!(ndjson_resp.status(), StatusCode::ACCEPTED);

    // Aguarda actor processar os lotes e valida /metrics antes do shutdown
    tokio::time::sleep(Duration::from_millis(30)).await;
    let metrics_resp = send(&proxy, "GET", "/metrics", Body::empty()).await;
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let prom_bytes = metrics_resp.into_body().collect().await.unwrap().to_bytes();
    let prom = String::from_utf8(prom_bytes.to_vec()).unwrap();
    assert!(prom.contains("siftlog_input_events_total 53"));
    assert!(prom.contains("siftlog_aggregated_events_total 49"));

    // 4. Graceful shutdown drena a janela ativa e entrega o resumo final ao sink!
    let (batches, alerts) = proxy.shutdown().await;
    assert_eq!(alerts.len(), 0);

    let items = decode_batches(&batches);
    // 1 novidade INFO + 3 ERROR + 1 resumo agregado (count=49) = 5 registros!
    assert_eq!(items.len(), 5);
    assert!(items.iter().all(|v| v.get("docker_labels").is_none()));
    assert_eq!(items.iter().filter(|v| v["level"] == "ERROR").count(), 3);

    let summary = items
        .iter()
        .find(|v| v.get("siftlog_summary") == Some(&Value::Bool(true)))
        .expect("resumo agregado deve ser emitido no shutdown");
    assert_eq!(summary["count"], 49);
    assert_eq!(summary["service"], "saker-e2e-api");
}

#[tokio::test]
async fn rejects_oversized_body_with_413_and_invalid_json_with_400() {
    let proxy = build_in_memory_proxy(ProxyConfig {
        max_body_bytes: 512,
        ..Default::default()
    })
    .unwrap();

    let oversized = send(&proxy, "POST", "/v1/logs", Body::from("a".repeat(2048))).await;
    assert_eq!(oversized.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let invalid = send(&proxy, "POST", "/v1/logs", Body::from("{not valid json")).await;
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    assert_eq!(proxy.metrics().snapshot().malformed_lines, 1);

    let _ = proxy.shutdown().await;
}

#[tokio::test]
async fn contains_error_flood_and_emits_single_spike_alert_in_json_array_mode() {
    let proxy = build_in_memory_proxy(ProxyConfig {
        reducer: ReducerConfig {
            spike: SpikeConfig {
                bucket_ms: 10_000,
                hard_cap_per_bucket: 5,
                alert_cooldown_ms: 60_000,
                ..Default::default()
            },
            ..Default::default()
        },
        upstream_format: UpstreamFormat::JsonArray,
        batch_flush_interval: Duration::from_millis(50),
        ..Default::default()
    })
    .unwrap();

    let flood: Vec<Value> = (0..100)
        .map(|i| {
            json!({
                "service": "payments-api",
                "level": "ERROR",
                "message": format!("Upstream timeout tx=550e8400-e29b-41d4-a716-{i:012x}")
            })
        })
        .collect();

    let resp = send(
        &proxy,
        "POST",
        "/api/v2/logs",
        Body::from(serde_json::to_vec(&flood).unwrap()),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);

    let (batches, alerts) = proxy.shutdown().await;
    let delivered = decode_batches(&batches);

    // 5 normais + 7 potências de 2 (1, 2, 4, 8, 16, 32, 64) = 12 erros entregues, 88 descartados
    assert_eq!(delivered.len(), 12);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].service, "payments-api");
    assert_eq!(alerts[0].count_in_bucket, 6);
}

#[tokio::test]
async fn enforces_api_key_on_ingest_routes_while_keeping_healthz_open() {
    let proxy = build_in_memory_proxy(ProxyConfig {
        api_key: ApiKey::new("sift_prod_key_42"),
        ..Default::default()
    })
    .unwrap();

    // /healthz continua aberto para probes do Kubernetes
    assert_eq!(
        send(&proxy, "GET", "/healthz", Body::empty())
            .await
            .status(),
        StatusCode::OK
    );

    let payload = r#"{"service":"api","level":"ERROR","message":"boom"}"#;

    // Sem header -> 401 Unauthorized
    let unauth = send(&proxy, "POST", "/v1/logs", Body::from(payload)).await;
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    assert!(unauth.headers().contains_key("www-authenticate"));

    // Chave incorreta -> 401 Unauthorized
    let wrong_req = Request::builder()
        .method("POST")
        .uri("/v1/logs")
        .header("authorization", "Bearer wrong_key")
        .body(Body::from(payload))
        .unwrap();
    let wrong_resp = proxy.router().unwrap().oneshot(wrong_req).await.unwrap();
    assert_eq!(wrong_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(proxy.metrics().snapshot().auth_failures, 2);

    // Authorization: Bearer correto -> 202 Accepted
    let bearer_req = Request::builder()
        .method("POST")
        .uri("/v1/logs")
        .header("authorization", "Bearer sift_prod_key_42")
        .body(Body::from(payload))
        .unwrap();
    assert_eq!(
        proxy
            .router()
            .unwrap()
            .oneshot(bearer_req)
            .await
            .unwrap()
            .status(),
        StatusCode::ACCEPTED
    );

    // DD-API-KEY correto em /api/v2/logs -> 202 Accepted
    let dd_req = Request::builder()
        .method("POST")
        .uri("/api/v2/logs")
        .header("dd-api-key", "sift_prod_key_42")
        .body(Body::from(payload))
        .unwrap();
    assert_eq!(
        proxy
            .router()
            .unwrap()
            .oneshot(dd_req)
            .await
            .unwrap()
            .status(),
        StatusCode::ACCEPTED
    );

    let (batches, _) = proxy.shutdown().await;
    assert_eq!(decode_batches(&batches).len(), 2);
}

#[tokio::test]
async fn archives_100_percent_raw_events_losslessly_while_reducing_hot_path() {
    let archive_dir = tempfile::TempDir::new().unwrap();
    let mut archive_cfg = ArchiveConfig::new(archive_dir.path());
    archive_cfg.max_events_per_segment = 20;

    let proxy = build_in_memory_proxy(ProxyConfig {
        reducer: ReducerConfig {
            window_ms: 60_000,
            ..Default::default()
        },
        drop_attributes: vec!["captured_headers".to_owned()],
        archive: Some(archive_cfg),
        ..Default::default()
    })
    .unwrap();

    let batch: Vec<Value> = (0..50)
        .map(|i| {
            json!({
                "timestamp": 1_765_230_000_000_i64 + i * 100,
                "service": "saker-runner",
                "level": "INFO",
                "message": format!("Proxy captured POST /api/items/550e8400-e29b-41d4-a716-{i:012x} status=201"),
                "captured_headers": { "x-trace": format!("trace-{i}") }
            })
        })
        .collect();

    let resp = send(
        &proxy,
        "POST",
        "/api/v2/logs",
        Body::from(serde_json::to_vec(&batch).unwrap()),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);

    // Shutdown fecha e sela os segmentos .jsonl.gz atomicamente
    let (hot_batches, _) = proxy.shutdown().await;
    let hot_items = decode_batches(&hot_batches);

    // Hot Path: apenas 2 registros (1 novidade + 1 resumo de 49 eventos), sem captured_headers!
    assert_eq!(hot_items.len(), 2);
    assert!(
        hot_items
            .iter()
            .all(|v| v.get("captured_headers").is_none())
    );

    // Cold Path (Flight Recorder): 100% dos 50 eventos originais recuperáveis com captured_headers intactos!
    let mut replayed = Vec::new();
    let outcome = replay_archive(
        archive_dir.path(),
        &ReplayQuery::default(),
        &mut replayed,
        DEFAULT_MAX_LINE_BYTES,
    )
    .unwrap();
    assert_eq!(outcome.segments_total, 3);
    assert_eq!(outcome.events_matched, 50);

    let replayed_text = String::from_utf8(replayed).unwrap();
    assert_eq!(replayed_text.lines().count(), 50);
    assert!(replayed_text.contains("captured_headers"));
    assert!(replayed_text.contains("trace-49"));
}

#[tokio::test]
async fn accepts_gzip_body_and_blocks_zip_bomb_corrupt_gzip_and_unknown_encoding() {
    use std::io::Write as _;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    let proxy = build_in_memory_proxy(ProxyConfig {
        max_body_bytes: 1024,
        ..Default::default()
    })
    .unwrap();

    // 1. Payload Gzip válido -> 202 Accepted
    let raw_ndjson = [
        r#"{"service":"gz-svc","level":"ERROR","message":"gzip ok 1"}"#,
        r#"{"service":"gz-svc","level":"ERROR","message":"gzip ok 2"}"#,
    ]
    .join("\n");
    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(raw_ndjson.as_bytes()).unwrap();
    let gz_valid = enc.finish().unwrap();

    let ok_req = Request::builder()
        .method("POST")
        .uri("/v1/logs")
        .header("content-encoding", "gzip")
        .body(Body::from(gz_valid))
        .unwrap();
    assert_eq!(
        proxy
            .router()
            .unwrap()
            .oneshot(ok_req)
            .await
            .unwrap()
            .status(),
        StatusCode::ACCEPTED
    );

    // 2. Zip-Bomb: ~100 bytes comprimidos que expandem para 64 KiB (> max_decompressed = 4 * 1024 = 4 KiB) -> 413!
    let mut bomb_enc = GzEncoder::new(Vec::new(), Compression::best());
    bomb_enc.write_all(&vec![b'A'; 64 * 1024]).unwrap();
    let gz_bomb = bomb_enc.finish().unwrap();
    assert!(gz_bomb.len() < 512, "zip bomb comprimido deve ser pequeno");

    let bomb_req = Request::builder()
        .method("POST")
        .uri("/v1/logs")
        .header("content-encoding", "gzip")
        .body(Body::from(gz_bomb))
        .unwrap();
    assert_eq!(
        proxy
            .router()
            .unwrap()
            .oneshot(bomb_req)
            .await
            .unwrap()
            .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );

    // 3. Gzip corrompido -> 400 Bad Request
    let bad_gz_req = Request::builder()
        .method("POST")
        .uri("/v1/logs")
        .header("content-encoding", "gzip")
        .body(Body::from(b"not-a-gzip-stream".to_vec()))
        .unwrap();
    assert_eq!(
        proxy
            .router()
            .unwrap()
            .oneshot(bad_gz_req)
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    // 4. Content-Encoding não suportado -> 415 Unsupported Media Type
    let unsupported_req = Request::builder()
        .method("POST")
        .uri("/v1/logs")
        .header("content-encoding", "br")
        .body(Body::from("hello"))
        .unwrap();
    assert_eq!(
        proxy
            .router()
            .unwrap()
            .oneshot(unsupported_req)
            .await
            .unwrap()
            .status(),
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );

    let (batches, _) = proxy.shutdown().await;
    let items = decode_batches(&batches);
    assert_eq!(items.len(), 2);
}

#[tokio::test]
async fn enforces_archive_retention_in_proxy_and_rejects_s3_without_archive_dir() {
    // 1. Fail-closed: s3_archive sem archive_dir deve falhar na inicialização
    let bad_cfg = ProxyConfig {
        s3_archive: Some(S3ArchiveConfig {
            endpoint: "http://minio:9000".to_owned(),
            bucket: "logs".to_owned(),
            prefix: String::new(),
            region: "us-east-1".to_owned(),
            access_key: ApiKey::new("ak").unwrap(),
            secret_key: ApiKey::new("sk").unwrap(),
        }),
        ..Default::default()
    };
    assert!(matches!(
        build_in_memory_proxy(bad_cfg),
        Err(ProxyError::S3RequiresArchiveDir)
    ));

    // 2. Retenção no proxy: 50 eventos com 10/segmento -> 5 segmentos, max_segments=2 -> 3 podados
    let archive_dir = tempfile::TempDir::new().unwrap();
    let mut archive_cfg = ArchiveConfig::new(archive_dir.path());
    archive_cfg.max_events_per_segment = 10;
    archive_cfg.retention = RetentionPolicy {
        max_segments: Some(2),
        ..Default::default()
    };

    let proxy = build_in_memory_proxy(ProxyConfig {
        archive: Some(archive_cfg),
        ..Default::default()
    })
    .unwrap();

    let batch: Vec<Value> = (0..50)
        .map(|i| {
            json!({
                "timestamp": 1_765_230_000_000_i64 + i * 1_000,
                "service": "ret-svc",
                "level": "INFO",
                "message": format!("retention event #{i}")
            })
        })
        .collect();
    let resp = send(
        &proxy,
        "POST",
        "/api/v2/logs",
        Body::from(serde_json::to_vec(&batch).unwrap()),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);

    // Aguarda worker de arquivo selar os 5 segmentos e podar os 3 mais antigos
    tokio::time::sleep(Duration::from_millis(80)).await;
    let metrics_resp = send(&proxy, "GET", "/metrics", Body::empty()).await;
    let prom_bytes = metrics_resp.into_body().collect().await.unwrap().to_bytes();
    let prom = String::from_utf8(prom_bytes.to_vec()).unwrap();
    assert!(prom.contains("siftlog_archive_evicted_segments_total 3"));

    let (_, _) = proxy.shutdown().await;

    let manifest = load_manifest(archive_dir.path()).unwrap();
    assert_eq!(manifest.len(), 2);
    assert!(manifest[0].file_name.starts_with("seg-000004-"));
    assert!(manifest[1].file_name.starts_with("seg-000005-"));

    let mut replayed = Vec::new();
    let outcome = replay_archive(
        archive_dir.path(),
        &ReplayQuery::default(),
        &mut replayed,
        DEFAULT_MAX_LINE_BYTES,
    )
    .unwrap();
    assert_eq!(outcome.events_matched, 20);
}

async fn send_authed(
    proxy: &InMemoryProxy,
    method: &str,
    uri: &str,
    header_name: &str,
    header_val: &str,
    body: Body,
) -> Response<Body> {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header_name, header_val)
        .body(body)
        .unwrap();
    proxy.router().unwrap().oneshot(req).await.unwrap()
}

#[tokio::test]
async fn hot_reloads_per_service_policies_via_http_enforcing_auth_and_rejecting_bad_toml() {
    let dir = tempfile::TempDir::new().unwrap();
    let cfg_path = dir.path().join("siftlog.toml");
    std::fs::write(
        &cfg_path,
        "[services.payments]\nlow_signal_mode = \"passthrough\"\ndrop_attributes = [\"secret_blob\"]\n\
         [services.noisy]\nlow_signal_mode = \"drop\"\nhigh_signal_min = \"warn\"\n",
    )
    .unwrap();

    let proxy = build_in_memory_proxy(ProxyConfig {
        api_key: ApiKey::new("admin-reload-key"),
        policies: load_policy_file(&cfg_path).unwrap(),
        policy_path: Some(cfg_path.clone()),
        ..Default::default()
    })
    .unwrap();

    // 1. 3 INFO de `payments` (passthrough + strip secret_blob) e 3 INFO de `noisy` (drop)
    let mut batch = Vec::new();
    for i in 0..3 {
        batch.push(json!({"service": "payments", "level": "INFO", "message": format!("pay id={i}"), "secret_blob": "x"}));
        batch.push(json!({"service": "noisy", "level": "INFO", "message": format!("ping id={i}")}));
    }
    let resp = send_authed(
        &proxy,
        "POST",
        "/api/v2/logs",
        "authorization",
        "Bearer admin-reload-key",
        Body::from(serde_json::to_vec(&batch).unwrap()),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);

    // 2. POST /admin/reload sem API Key -> 401 Unauthorized (fail-closed)
    assert_eq!(
        send(&proxy, "POST", "/admin/reload", Body::empty())
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // 3. TOML inválido (typo via deny_unknown_fields) -> 400 e mantém política antiga intacta
    std::fs::write(
        &cfg_path,
        "[services.noisy]\nlow_signal_mod = \"passthrough\"\n",
    )
    .unwrap();
    let bad = send_authed(
        &proxy,
        "POST",
        "/admin/reload",
        "dd-api-key",
        "admin-reload-key",
        Body::empty(),
    )
    .await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

    let drop_resp = send_authed(
        &proxy,
        "POST",
        "/v1/logs",
        "authorization",
        "Bearer admin-reload-key",
        Body::from(r#"{"service":"noisy","level":"INFO","message":"still dropped"}"#),
    )
    .await;
    assert_eq!(drop_resp.status(), StatusCode::ACCEPTED);

    // 4. TOML válido muda `noisy` para passthrough -> 200 OK com generation=2
    std::fs::write(
        &cfg_path,
        "[services.payments]\nlow_signal_mode = \"passthrough\"\ndrop_attributes = [\"secret_blob\"]\n\
         [services.noisy]\nlow_signal_mode = \"passthrough\"\n",
    )
    .unwrap();
    let ok = send_authed(
        &proxy,
        "POST",
        "/admin/reload",
        "authorization",
        "Bearer admin-reload-key",
        Body::empty(),
    )
    .await;
    assert_eq!(ok.status(), StatusCode::OK);
    let ack: Value =
        serde_json::from_slice(&ok.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(ack["generation"], 2);
    assert_eq!(ack["services"], 2);

    // 5. Agora 2 INFO de `noisy` passam direto sem reiniciar o proxy!
    let pass_resp = send_authed(
        &proxy,
        "POST",
        "/v1/logs",
        "authorization",
        "Bearer admin-reload-key",
        Body::from("{\"service\":\"noisy\",\"level\":\"INFO\",\"message\":\"now passing 1\"}\n{\"service\":\"noisy\",\"level\":\"INFO\",\"message\":\"now passing 2\"}"),
    )
    .await;
    assert_eq!(pass_resp.status(), StatusCode::ACCEPTED);

    tokio::time::sleep(Duration::from_millis(50)).await;
    let snap = proxy.metrics().snapshot();
    assert_eq!(snap.dropped_by_policy, 4);
    assert_eq!(snap.policy_reloads, 1);
    assert_eq!(snap.policy_reload_errors, 1);

    let (batches, _) = proxy.shutdown().await;
    let items = decode_batches(&batches);
    assert_eq!(items.len(), 5);
    assert!(items.iter().all(|v| v.get("secret_blob").is_none()));
}

fn build_sample_otlp_protobuf_payloads(start_ns: u64) -> (Vec<u8>, Vec<u8>) {
    let kv = |k: &str, v: &str| KeyValue {
        key: k.to_owned(),
        value: Some(AnyValue {
            value: Some(AnyValueKind::StringValue(v.to_owned())),
        }),
    };

    let log_records: Vec<LogRecord> = (0..10)
        .map(|i| LogRecord {
            time_unix_nano: 1_765_230_000_000_000_000 + i * 1_000_000,
            severity_number: 9,
            severity_text: String::new(),
            body: Some(AnyValue {
                value: Some(AnyValueKind::StringValue(format!(
                    "OTLP GET /items latency={i}ms"
                ))),
            }),
            attributes: vec![kv("http.method", "GET")],
            trace_id: Vec::new(),
            span_id: Vec::new(),
            observed_time_unix_nano: 0,
        })
        .collect();
    let proto_logs = ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            resource: Some(Resource {
                attributes: vec![kv("service.name", "otel-api")],
            }),
            scope_logs: vec![ScopeLogs { log_records }],
        }],
    }
    .encode_to_vec();

    let proto_traces = ExportTraceServiceRequest {
        resource_spans: vec![ResourceSpans {
            resource: Some(Resource {
                attributes: vec![kv("service.name", "otel-checkout")],
            }),
            scope_spans: vec![ScopeSpans {
                spans: vec![
                    Span {
                        trace_id: vec![0xaa; 16],
                        span_id: vec![0x01; 8],
                        parent_span_id: Vec::new(),
                        name: "POST /pay".to_owned(),
                        kind: 2,
                        start_time_unix_nano: start_ns,
                        end_time_unix_nano: start_ns + 40_000_000,
                        attributes: Vec::new(),
                        status: Some(Status {
                            message: String::new(),
                            code: 1,
                        }),
                    },
                    Span {
                        trace_id: vec![0xaa; 16],
                        span_id: vec![0x02; 8],
                        parent_span_id: vec![0x01; 8],
                        name: "db.charge".to_owned(),
                        kind: 3,
                        start_time_unix_nano: start_ns + 10_000_000,
                        end_time_unix_nano: start_ns + 35_000_000,
                        attributes: Vec::new(),
                        status: Some(Status {
                            message: "deadlock".to_owned(),
                            code: 2,
                        }),
                    },
                    Span {
                        trace_id: vec![0xbb; 16],
                        span_id: vec![0x03; 8],
                        parent_span_id: Vec::new(),
                        name: "POST /pay".to_owned(),
                        kind: 2,
                        start_time_unix_nano: start_ns,
                        end_time_unix_nano: start_ns + 700_000_000,
                        attributes: Vec::new(),
                        status: Some(Status {
                            message: String::new(),
                            code: 1,
                        }),
                    },
                ],
            }],
        }],
    }
    .encode_to_vec();

    (proto_logs, proto_traces)
}

#[tokio::test]
async fn ingests_otlp_protobuf_and_json_logs_and_tail_samples_traces() {
    let proxy = build_in_memory_proxy(ProxyConfig {
        reducer: ReducerConfig {
            window_ms: 60_000,
            ..Default::default()
        },
        trace_sampler: TraceSamplerConfig {
            decision_wait_ms: 5_000,
            slow_threshold_ms: 500,
            healthy_sample_rate: 0.0,
            ..Default::default()
        },
        ..Default::default()
    })
    .unwrap();

    let start_ns = 1_700_000_000_000_000_000_u64;
    let (proto_logs, proto_traces) = build_sample_otlp_protobuf_payloads(start_ns);

    // 1. OTLP Logs em Protobuf binário (10 INFO repetitivos -> reduzidos a 1 novidade + 1 resumo!)
    let log_req = Request::builder()
        .method("POST")
        .uri("/v1/logs")
        .header("content-type", "application/x-protobuf")
        .body(Body::from(proto_logs))
        .unwrap();
    assert_eq!(
        proxy
            .router()
            .unwrap()
            .oneshot(log_req)
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 2. OTLP Traces em Protobuf: 1 trace com erro (2 spans: raiz OK + filho ERROR) + 1 trace lento (700ms)
    let trace_req = Request::builder()
        .method("POST")
        .uri("/v1/traces")
        .header("content-type", "application/x-protobuf")
        .body(Body::from(proto_traces))
        .unwrap();
    assert_eq!(
        proxy
            .router()
            .unwrap()
            .oneshot(trace_req)
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 3. OTLP Traces em JSON: 20 traces saudáveis e rápidos (20ms) da mesma operação já conhecida -> 100% descartados!
    let healthy_spans: Vec<Value> = (1..=20_u64)
        .map(|i| {
            json!({
                "traceId": format!("{i:032x}"),
                "spanId": format!("{i:016x}"),
                "name": "POST /pay",
                "startTimeUnixNano": start_ns.to_string(),
                "endTimeUnixNano": (start_ns + 20_000_000).to_string(),
                "status": {"code": 1}
            })
        })
        .collect();
    let json_traces = json!({
        "resourceSpans": [{
            "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "otel-checkout"}}]},
            "scopeSpans": [{"spans": healthy_spans}]
        }]
    });
    let json_trace_resp = send(
        &proxy,
        "POST",
        "/v1/traces",
        Body::from(serde_json::to_vec(&json_traces).unwrap()),
    )
    .await;
    assert_eq!(json_trace_resp.status(), StatusCode::OK);

    let (log_batches, trace_batches, _) = proxy.shutdown_with_traces().await;
    let logs = decode_batches(&log_batches);
    let spans = decode_batches(&trace_batches);

    assert_eq!(logs.len(), 2);
    assert_eq!(spans.len(), 3);
    assert_eq!(
        spans
            .iter()
            .filter(|s| s["trace_id"] == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .count(),
        2
    );
    assert_eq!(
        spans
            .iter()
            .filter(|s| s["trace_id"] == "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
            .count(),
        1
    );
}
