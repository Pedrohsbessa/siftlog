use std::fmt::Write as _;

use prost::Message as _;
use serde::Serialize;
use serde_json::{Map, Value};
use siftlog_core::model::{LogEvent, Severity};
use siftlog_core::trace::SpanSummary;
use thiserror::Error;

use crate::otlp::proto::{
    AnyValue, AnyValueKind, ExportLogsServiceRequest, ExportTraceServiceRequest, KeyValue, Resource,
};

const OTLP_STATUS_CODE_ERROR: i32 = 2;

#[derive(Debug, Error)]
pub enum OtlpDecodeError {
    #[error("payload OTLP Protobuf inválido: {0}")]
    Protobuf(#[from] prost::DecodeError),
    #[error("payload OTLP JSON inválido: {0}")]
    Json(#[from] serde_json::Error),
    #[error("payload OTLP JSON deve ser um objeto raiz contendo resourceLogs ou resourceSpans")]
    InvalidRootObject,
}

/// Span decodificado pronto para o `TraceSampler` + encaminhamento HTTP ao upstream de traces.
#[derive(Debug, Clone)]
pub struct DecodedSpan {
    pub summary: SpanSummary,
    pub raw_json: Vec<u8>,
}

#[derive(Serialize)]
struct NormalizedSpanJson<'a> {
    trace_id: String,
    span_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_span_id: Option<String>,
    service: &'a str,
    name: &'a str,
    kind: i32,
    start_time_unix_nano: u64,
    end_time_unix_nano: u64,
    duration_ms: u64,
    is_error: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    status_message: Option<&'a str>,
    #[serde(skip_serializing_if = "Map::is_empty")]
    attributes: Map<String, Value>,
}

/// Decodifica `ExportLogsServiceRequest` em Protobuf binário para `(raw_json, LogEvent)`.
pub fn decode_otlp_logs_protobuf(
    bytes: &[u8],
) -> Result<Vec<(Vec<u8>, LogEvent)>, OtlpDecodeError> {
    let req = ExportLogsServiceRequest::decode(bytes)?;
    let mut records = Vec::new();

    for rl in req.resource_logs {
        let service = extract_proto_service(rl.resource.as_ref());
        for sl in rl.scope_logs {
            for rec in sl.log_records {
                let ts_ns = if rec.time_unix_nano > 0 {
                    rec.time_unix_nano
                } else {
                    rec.observed_time_unix_nano
                };
                let timestamp_ms = if ts_ns > 0 {
                    Some(i64::try_from(ts_ns / 1_000_000).unwrap_or(i64::MAX))
                } else {
                    None
                };
                let severity = parse_otlp_severity(rec.severity_number, &rec.severity_text);
                let message = rec
                    .body
                    .as_ref()
                    .map_or_else(String::new, any_value_to_text);

                let mut obj = Map::new();
                if let Some(ts) = timestamp_ms {
                    obj.insert("timestamp".to_owned(), Value::from(ts));
                }
                obj.insert("service".to_owned(), Value::String(service.clone()));
                obj.insert(
                    "level".to_owned(),
                    Value::String(severity.as_str().to_owned()),
                );
                obj.insert("message".to_owned(), Value::String(message.clone()));
                if !rec.trace_id.is_empty() {
                    obj.insert(
                        "trace_id".to_owned(),
                        Value::String(hex_encode(&rec.trace_id)),
                    );
                }
                if !rec.span_id.is_empty() {
                    obj.insert(
                        "span_id".to_owned(),
                        Value::String(hex_encode(&rec.span_id)),
                    );
                }
                for kv in &rec.attributes {
                    if let Some(val) = kv.value.as_ref().map(any_value_to_json) {
                        obj.insert(kv.key.clone(), val);
                    }
                }

                if let Ok(raw_json) = serde_json::to_vec(&obj) {
                    let event = LogEvent {
                        timestamp_ms,
                        service: service.clone(),
                        severity,
                        message,
                        raw_bytes: raw_json.len(),
                        attributes: Vec::new(),
                    };
                    records.push((raw_json, event));
                }
            }
        }
    }

    Ok(records)
}

/// Decodifica um objeto JSON OTLP (`{"resourceLogs": [...]}`) para `(raw_json, LogEvent)`.
pub fn decode_otlp_logs_json(root: &Map<String, Value>) -> Vec<(Vec<u8>, LogEvent)> {
    let mut records = Vec::new();
    let Some(resource_logs) = root.get("resourceLogs").and_then(Value::as_array) else {
        return records;
    };

    for rl in resource_logs {
        let service = extract_json_service(rl.get("resource"));
        let Some(scope_logs) = rl.get("scopeLogs").and_then(Value::as_array) else {
            continue;
        };
        for sl in scope_logs {
            let Some(log_records) = sl.get("logRecords").and_then(Value::as_array) else {
                continue;
            };
            for rec in log_records {
                if let Some(decoded) = decode_single_json_log(&service, rec) {
                    records.push(decoded);
                }
            }
        }
    }

    records
}

fn decode_single_json_log(service: &str, rec: &Value) -> Option<(Vec<u8>, LogEvent)> {
    let map = rec.as_object()?;
    let ts_ns = parse_u64_field(map.get("timeUnixNano"))
        .filter(|&v| v > 0)
        .or_else(|| parse_u64_field(map.get("observedTimeUnixNano")))
        .unwrap_or(0);
    let timestamp_ms = if ts_ns > 0 {
        Some(i64::try_from(ts_ns / 1_000_000).unwrap_or(i64::MAX))
    } else {
        None
    };
    let sev_num = map
        .get("severityNumber")
        .and_then(Value::as_i64)
        .and_then(|v| i32::try_from(v).ok())
        .unwrap_or(0);
    let sev_text = map
        .get("severityText")
        .and_then(Value::as_str)
        .unwrap_or("");
    let severity = parse_otlp_severity(sev_num, sev_text);
    let message = map
        .get("body")
        .map(json_any_value_to_text)
        .unwrap_or_default();

    let mut obj = Map::new();
    if let Some(ts) = timestamp_ms {
        obj.insert("timestamp".to_owned(), Value::from(ts));
    }
    obj.insert("service".to_owned(), Value::String(service.to_owned()));
    obj.insert(
        "level".to_owned(),
        Value::String(severity.as_str().to_owned()),
    );
    obj.insert("message".to_owned(), Value::String(message.clone()));
    if let Some(tid) = map
        .get("traceId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        obj.insert("trace_id".to_owned(), Value::String(tid.to_owned()));
    }
    if let Some(sid) = map
        .get("spanId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        obj.insert("span_id".to_owned(), Value::String(sid.to_owned()));
    }
    if let Some(attrs) = map.get("attributes").and_then(Value::as_array) {
        for kv in attrs {
            if let Some((k, v)) = extract_json_kv(kv) {
                obj.insert(k, v);
            }
        }
    }

    let raw_json = serde_json::to_vec(&obj).ok()?;
    let event = LogEvent {
        timestamp_ms,
        service: service.to_owned(),
        severity,
        message,
        raw_bytes: raw_json.len(),
        attributes: Vec::new(),
    };
    Some((raw_json, event))
}

/// Decodifica `ExportTraceServiceRequest` em Protobuf binário para lista de `DecodedSpan`.
pub fn decode_otlp_traces_protobuf(bytes: &[u8]) -> Result<Vec<DecodedSpan>, OtlpDecodeError> {
    let req = ExportTraceServiceRequest::decode(bytes)?;
    let mut out = Vec::new();

    for rs in req.resource_spans {
        let service = extract_proto_service(rs.resource.as_ref());
        for ss in rs.scope_spans {
            for span in ss.spans {
                let trace_id = fit_fixed_bytes::<16>(&span.trace_id);
                let span_id = fit_fixed_bytes::<8>(&span.span_id);
                let is_error = span
                    .status
                    .as_ref()
                    .is_some_and(|st| st.code == OTLP_STATUS_CODE_ERROR);
                let status_message = span
                    .status
                    .as_ref()
                    .map(|st| st.message.as_str())
                    .filter(|m| !m.is_empty());
                let duration_ms = span
                    .end_time_unix_nano
                    .saturating_sub(span.start_time_unix_nano)
                    / 1_000_000;

                let mut attrs = Map::new();
                for kv in &span.attributes {
                    if let Some(val) = kv.value.as_ref().map(any_value_to_json) {
                        attrs.insert(kv.key.clone(), val);
                    }
                }

                let parent_hex = if span.parent_span_id.is_empty() {
                    None
                } else {
                    Some(hex_encode(&span.parent_span_id))
                };
                let dto = NormalizedSpanJson {
                    trace_id: hex_encode(&trace_id),
                    span_id: hex_encode(&span_id),
                    parent_span_id: parent_hex,
                    service: &service,
                    name: &span.name,
                    kind: span.kind,
                    start_time_unix_nano: span.start_time_unix_nano,
                    end_time_unix_nano: span.end_time_unix_nano,
                    duration_ms,
                    is_error,
                    status_message,
                    attributes: attrs,
                };
                if let Ok(raw_json) = serde_json::to_vec(&dto) {
                    let raw_bytes = raw_json.len();
                    out.push(DecodedSpan {
                        summary: SpanSummary {
                            trace_id,
                            span_id,
                            service: service.clone(),
                            name: span.name,
                            start_time_ns: span.start_time_unix_nano,
                            end_time_ns: span.end_time_unix_nano,
                            is_error,
                            raw_bytes,
                        },
                        raw_json,
                    });
                }
            }
        }
    }

    Ok(out)
}

/// Decodifica `ExportTraceServiceRequest` em OTLP JSON (`{"resourceSpans": [...]}`).
pub fn decode_otlp_traces_json(bytes: &[u8]) -> Result<Vec<DecodedSpan>, OtlpDecodeError> {
    let val: Value = serde_json::from_slice(bytes)?;
    let root = val.as_object().ok_or(OtlpDecodeError::InvalidRootObject)?;
    let resource_spans = root
        .get("resourceSpans")
        .and_then(Value::as_array)
        .ok_or(OtlpDecodeError::InvalidRootObject)?;

    let mut out = Vec::new();
    for rs in resource_spans {
        let service = extract_json_service(rs.get("resource"));
        let Some(scope_spans) = rs.get("scopeSpans").and_then(Value::as_array) else {
            continue;
        };
        for ss in scope_spans {
            let Some(spans) = ss.get("spans").and_then(Value::as_array) else {
                continue;
            };
            for span_val in spans {
                if let Some(decoded) = decode_single_json_span(&service, span_val) {
                    out.push(decoded);
                }
            }
        }
    }

    Ok(out)
}

fn decode_single_json_span(service: &str, span_val: &Value) -> Option<DecodedSpan> {
    let map = span_val.as_object()?;
    let trace_hex = map.get("traceId").and_then(Value::as_str).unwrap_or("");
    let span_hex = map.get("spanId").and_then(Value::as_str).unwrap_or("");
    let trace_id = parse_hex_fixed::<16>(trace_hex)?;
    let span_id = parse_hex_fixed::<8>(span_hex).unwrap_or([0_u8; 8]);

    let name = map
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("unnamed-span")
        .to_owned();
    let kind = map
        .get("kind")
        .and_then(Value::as_i64)
        .and_then(|v| i32::try_from(v).ok())
        .unwrap_or(0);
    let start_ns = parse_u64_field(map.get("startTimeUnixNano")).unwrap_or(0);
    let end_ns = parse_u64_field(map.get("endTimeUnixNano")).unwrap_or(start_ns);
    let duration_ms = end_ns.saturating_sub(start_ns) / 1_000_000;

    let status_obj = map.get("status").and_then(Value::as_object);
    let is_error = status_obj.is_some_and(|st| {
        st.get("code").is_some_and(|c| {
            c.as_i64() == Some(i64::from(OTLP_STATUS_CODE_ERROR))
                || c.as_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case("STATUS_CODE_ERROR") || s == "ERROR")
        })
    });
    let status_message = status_obj
        .and_then(|st| st.get("message"))
        .and_then(Value::as_str)
        .filter(|m| !m.is_empty());

    let mut attrs = Map::new();
    if let Some(arr) = map.get("attributes").and_then(Value::as_array) {
        for kv in arr {
            if let Some((k, v)) = extract_json_kv(kv) {
                attrs.insert(k, v);
            }
        }
    }

    let parent_span_id = map
        .get("parentSpanId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let dto = NormalizedSpanJson {
        trace_id: hex_encode(&trace_id),
        span_id: hex_encode(&span_id),
        parent_span_id,
        service,
        name: &name,
        kind,
        start_time_unix_nano: start_ns,
        end_time_unix_nano: end_ns,
        duration_ms,
        is_error,
        status_message,
        attributes: attrs,
    };
    let raw_json = serde_json::to_vec(&dto).ok()?;
    let raw_bytes = raw_json.len();

    Some(DecodedSpan {
        summary: SpanSummary {
            trace_id,
            span_id,
            service: service.to_owned(),
            name,
            start_time_ns: start_ns,
            end_time_ns: end_ns,
            is_error,
            raw_bytes,
        },
        raw_json,
    })
}

fn parse_otlp_severity(severity_number: i32, severity_text: &str) -> Severity {
    if !severity_text.trim().is_empty()
        && let Some(parsed) = Severity::parse(severity_text)
    {
        return parsed;
    }
    match severity_number {
        1..=4 => Severity::Trace,
        5..=8 => Severity::Debug,
        13..=16 => Severity::Warn,
        17..=20 => Severity::Error,
        21..=24 => Severity::Fatal,
        _ => Severity::Info,
    }
}

fn extract_proto_service(resource: Option<&Resource>) -> String {
    let Some(res) = resource else {
        return "unknown".to_owned();
    };
    find_proto_attr(&res.attributes, "service.name")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "unknown".to_owned())
}

fn find_proto_attr(attrs: &[KeyValue], key: &str) -> Option<String> {
    attrs
        .iter()
        .find(|kv| kv.key == key)
        .and_then(|kv| kv.value.as_ref())
        .map(any_value_to_text)
}

fn any_value_to_text(val: &AnyValue) -> String {
    match val.value.as_ref() {
        Some(AnyValueKind::StringValue(s)) => s.clone(),
        Some(AnyValueKind::BoolValue(b)) => b.to_string(),
        Some(AnyValueKind::IntValue(i)) => i.to_string(),
        Some(AnyValueKind::DoubleValue(d)) => d.to_string(),
        Some(AnyValueKind::BytesValue(b)) => hex_encode(b),
        Some(AnyValueKind::ArrayValue(_) | AnyValueKind::KvlistValue(_)) => {
            any_value_to_json(val).to_string()
        }
        None => String::new(),
    }
}

fn any_value_to_json(val: &AnyValue) -> Value {
    match val.value.as_ref() {
        Some(AnyValueKind::StringValue(s)) => Value::String(s.clone()),
        Some(AnyValueKind::BoolValue(b)) => Value::Bool(*b),
        Some(AnyValueKind::IntValue(i)) => Value::from(*i),
        Some(AnyValueKind::DoubleValue(d)) => Value::from(*d),
        Some(AnyValueKind::BytesValue(b)) => Value::String(hex_encode(b)),
        Some(AnyValueKind::ArrayValue(arr)) => {
            Value::Array(arr.values.iter().map(any_value_to_json).collect())
        }
        Some(AnyValueKind::KvlistValue(list)) => {
            let mut m = Map::new();
            for kv in &list.values {
                if let Some(v) = kv.value.as_ref() {
                    m.insert(kv.key.clone(), any_value_to_json(v));
                }
            }
            Value::Object(m)
        }
        None => Value::Null,
    }
}

fn extract_json_service(resource: Option<&Value>) -> String {
    let Some(attrs) = resource
        .and_then(|r| r.get("attributes"))
        .and_then(Value::as_array)
    else {
        return "unknown".to_owned();
    };
    for kv in attrs {
        if kv.get("key").and_then(Value::as_str) == Some("service.name")
            && let Some(val) = kv.get("value")
        {
            let text = json_any_value_to_text(val);
            if !text.trim().is_empty() {
                return text;
            }
        }
    }
    "unknown".to_owned()
}

fn extract_json_kv(kv: &Value) -> Option<(String, Value)> {
    let key = kv.get("key").and_then(Value::as_str)?.to_owned();
    let val = kv.get("value")?;
    Some((key, json_any_value_unwrap(val)))
}

fn json_any_value_to_text(val: &Value) -> String {
    if let Some(s) = val.as_str() {
        return s.to_owned();
    }
    if let Some(obj) = val.as_object() {
        if let Some(s) = obj.get("stringValue").and_then(Value::as_str) {
            return s.to_owned();
        }
        if let Some(v) = obj.get("intValue") {
            return v.as_str().map_or_else(|| v.to_string(), str::to_owned);
        }
        if let Some(b) = obj.get("boolValue").and_then(Value::as_bool) {
            return b.to_string();
        }
        if let Some(d) = obj.get("doubleValue").and_then(Value::as_f64) {
            return d.to_string();
        }
    }
    val.to_string()
}

fn json_any_value_unwrap(val: &Value) -> Value {
    let Some(obj) = val.as_object() else {
        return val.clone();
    };
    if let Some(v) = obj.get("stringValue") {
        return v.clone();
    }
    if let Some(v) = obj.get("boolValue") {
        return v.clone();
    }
    if let Some(v) = obj.get("intValue") {
        return v
            .as_str()
            .and_then(|s| s.parse::<i64>().ok())
            .map_or_else(|| v.clone(), Value::from);
    }
    if let Some(v) = obj.get("doubleValue") {
        return v.clone();
    }
    val.clone()
}

fn parse_u64_field(val: Option<&Value>) -> Option<u64> {
    let v = val?;
    v.as_u64()
        .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
}

fn fit_fixed_bytes<const N: usize>(src: &[u8]) -> [u8; N] {
    let mut out = [0_u8; N];
    let len = src.len().min(N);
    out[N - len..].copy_from_slice(&src[..len]);
    out
}

fn parse_hex_fixed<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let trimmed = hex.trim();
    if trimmed.len() != N * 2 {
        return None;
    }
    let mut out = [0_u8; N];
    let (pairs, _) = trimmed.as_bytes().as_chunks::<2>();
    for (idx, chunk) in pairs.iter().enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::otlp::proto::{
        LogRecord, ResourceLogs, ResourceSpans, ScopeLogs, ScopeSpans, Span, Status,
    };

    fn kv_str(k: &str, v: &str) -> KeyValue {
        KeyValue {
            key: k.to_owned(),
            value: Some(AnyValue {
                value: Some(AnyValueKind::StringValue(v.to_owned())),
            }),
        }
    }

    #[test]
    fn round_trips_otlp_logs_protobuf_and_json() {
        let req = ExportLogsServiceRequest {
            resource_logs: vec![ResourceLogs {
                resource: Some(Resource {
                    attributes: vec![kv_str("service.name", "otel-checkout")],
                }),
                scope_logs: vec![ScopeLogs {
                    log_records: vec![LogRecord {
                        time_unix_nano: 1_765_230_000_000_000_000,
                        severity_number: 17, // ERROR
                        severity_text: String::new(),
                        body: Some(AnyValue {
                            value: Some(AnyValueKind::StringValue(
                                "Payment gateway timeout".to_owned(),
                            )),
                        }),
                        attributes: vec![kv_str("http.method", "POST")],
                        trace_id: vec![0xaa; 16],
                        span_id: vec![0xbb; 8],
                        observed_time_unix_nano: 0,
                    }],
                }],
            }],
        };

        let wire = req.encode_to_vec();
        let decoded = decode_otlp_logs_protobuf(&wire).unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].1.service, "otel-checkout");
        assert_eq!(decoded[0].1.severity, Severity::Error);
        assert_eq!(decoded[0].1.message, "Payment gateway timeout");
        assert_eq!(decoded[0].1.timestamp_ms, Some(1_765_230_000_000));

        // OTLP JSON equivalente
        let json_val: Value = serde_json::json!({
            "resourceLogs": [{
                "resource": {
                    "attributes": [{"key": "service.name", "value": {"stringValue": "otel-json-svc"}}]
                },
                "scopeLogs": [{
                    "logRecords": [{
                        "timeUnixNano": "1765230001000000000",
                        "severityNumber": 9,
                        "body": {"stringValue": "GET /healthz ok"}
                    }]
                }]
            }]
        });
        let json_decoded = decode_otlp_logs_json(json_val.as_object().unwrap());
        assert_eq!(json_decoded.len(), 1);
        assert_eq!(json_decoded[0].1.service, "otel-json-svc");
        assert_eq!(json_decoded[0].1.severity, Severity::Info);
        assert_eq!(json_decoded[0].1.message, "GET /healthz ok");
    }

    #[test]
    fn round_trips_otlp_traces_protobuf_and_json_including_error_status() {
        let req = ExportTraceServiceRequest {
            resource_spans: vec![ResourceSpans {
                resource: Some(Resource {
                    attributes: vec![kv_str("service.name", "otel-orders")],
                }),
                scope_spans: vec![ScopeSpans {
                    spans: vec![Span {
                        trace_id: vec![0x11; 16],
                        span_id: vec![0x22; 8],
                        parent_span_id: Vec::new(),
                        name: "POST /orders".to_owned(),
                        kind: 2,
                        start_time_unix_nano: 1_700_000_000_000_000_000,
                        end_time_unix_nano: 1_700_000_000_750_000_000,
                        attributes: vec![kv_str("http.route", "/orders")],
                        status: Some(Status {
                            message: "DB deadlocked".to_owned(),
                            code: 2,
                        }),
                    }],
                }],
            }],
        };

        let spans = decode_otlp_traces_protobuf(&req.encode_to_vec()).unwrap();
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].summary.service, "otel-orders");
        assert_eq!(spans[0].summary.name, "POST /orders");
        assert!(spans[0].summary.is_error);
        assert_eq!(
            (spans[0].summary.end_time_ns - spans[0].summary.start_time_ns) / 1_000_000,
            750
        );

        let json_payload = serde_json::to_vec(&serde_json::json!({
            "resourceSpans": [{
                "resource": {
                    "attributes": [{"key": "service.name", "value": {"stringValue": "otel-json-trace"}}]
                },
                "scopeSpans": [{
                    "spans": [{
                        "traceId": "0102030405060708090a0b0c0d0e0f10",
                        "spanId": "0102030405060708",
                        "name": "GET /catalog",
                        "startTimeUnixNano": "1700000000000000000",
                        "endTimeUnixNano": "1700000000050000000",
                        "status": {"code": "STATUS_CODE_ERROR", "message": "boom"}
                    }]
                }]
            }]
        }))
        .unwrap();
        let json_spans = decode_otlp_traces_json(&json_payload).unwrap();
        assert_eq!(json_spans.len(), 1);
        assert_eq!(json_spans[0].summary.service, "otel-json-trace");
        assert!(json_spans[0].summary.is_error);
        assert_eq!(json_spans[0].summary.trace_id[0], 0x01);
        assert_eq!(json_spans[0].summary.trace_id[15], 0x10);
    }

    #[test]
    fn rejects_corrupted_protobuf_wire_bytes() {
        assert!(matches!(
            decode_otlp_logs_protobuf(&[0xff, 0xff, 0xff, 0xff, 0xff]),
            Err(OtlpDecodeError::Protobuf(_))
        ));
    }
}
