use std::io::{self, BufRead, Write};

use serde_json::Value;
use siftlog_core::analyzer::FinOpsAnalyzer;
use siftlog_core::model::{AttributeSize, LogEvent, Severity};
use thiserror::Error;

/// Limite padrão de 1 MiB por linha para prevenir exaustão de memória (DoS/OOM).
pub const DEFAULT_MAX_LINE_BYTES: usize = 1024 * 1024;
const MIN_MAX_LINE_BYTES: usize = 64;

const MESSAGE_KEYS: &[&str] = &["message", "msg", "log", "body"];
const LEVEL_KEYS: &[&str] = &["level", "severity", "status", "lvl"];
const SERVICE_KEYS: &[&str] = &["service", "app", "service_name", "logger", "component"];
const TIMESTAMP_KEYS: &[&str] = &["timestamp", "ts", "time", "@timestamp"];

#[derive(Debug, Error)]
pub enum IngestError {
    #[error("erro de I/O ao ler stream de logs: {0}")]
    Io(#[from] io::Error),
    #[error("max_line_bytes deve ser >= {MIN_MAX_LINE_BYTES}, recebido {0}")]
    InvalidMaxLineBytes(usize),
}

/// Faz parsing de uma única linha JSON para o modelo de domínio `LogEvent`.
pub fn parse_ndjson_line(line: &str) -> Option<LogEvent> {
    parse_ndjson_with_map(line).map(|(_, event)| event)
}

/// Consome um stream NDJSON linha a linha com limite rígido de bytes por linha (anti-OOM).
/// Retorna a quantidade de linhas não-vazias inspecionadas (válidas + malformadas).
pub fn ingest_ndjson_reader<R: BufRead>(
    reader: R,
    analyzer: &mut FinOpsAnalyzer,
    max_line_bytes: usize,
) -> Result<u64, IngestError> {
    let mut inspected = 0_u64;
    for_each_bounded_line(reader, max_line_bytes, |item| -> Result<(), IngestError> {
        match item {
            BoundedLine::Valid(line) => {
                inspected += 1;
                match parse_ndjson_line(line) {
                    Some(event) => analyzer.ingest(&event),
                    None => analyzer.record_malformed(),
                }
            }
            BoundedLine::Oversized | BoundedLine::InvalidUtf8 => {
                inspected += 1;
                analyzer.record_malformed();
            }
        }
        Ok(())
    })?;
    Ok(inspected)
}

/// Linha lida com limite estrito de bytes por `for_each_bounded_line`.
#[derive(Debug, Clone, Copy)]
pub(crate) enum BoundedLine<'a> {
    Valid(&'a str),
    Oversized,
    InvalidUtf8,
}

/// Scanner streaming anti-OOM reutilizado por `analyze` e `filter`.
pub(crate) fn for_each_bounded_line<R, E, F>(
    mut reader: R,
    max_line_bytes: usize,
    mut on_line: F,
) -> Result<(), E>
where
    R: BufRead,
    E: From<IngestError>,
    F: FnMut(BoundedLine<'_>) -> Result<(), E>,
{
    if max_line_bytes < MIN_MAX_LINE_BYTES {
        return Err(IngestError::InvalidMaxLineBytes(max_line_bytes).into());
    }

    let mut line_buf = Vec::with_capacity(4096.min(max_line_bytes));
    let mut oversized = false;

    loop {
        let available = reader.fill_buf().map_err(IngestError::from)?;
        if available.is_empty() {
            if oversized {
                on_line(BoundedLine::Oversized)?;
            } else {
                dispatch_buffered(&line_buf, &mut on_line)?;
            }
            break;
        }

        let newline_pos = available.iter().position(|&b| b == b'\n');
        let (chunk, consumed, hit_newline) = match newline_pos {
            Some(idx) => (&available[..idx], idx + 1, true),
            None => (available, available.len(), false),
        };

        if !oversized {
            if line_buf.len().saturating_add(chunk.len()) > max_line_bytes {
                oversized = true;
                line_buf.clear();
            } else {
                line_buf.extend_from_slice(chunk);
            }
        }

        reader.consume(consumed);

        if hit_newline {
            if oversized {
                on_line(BoundedLine::Oversized)?;
                oversized = false;
            } else {
                dispatch_buffered(&line_buf, &mut on_line)?;
            }
            line_buf.clear();
        }
    }

    Ok(())
}

fn dispatch_buffered<E, F>(buf: &[u8], on_line: &mut F) -> Result<(), E>
where
    F: FnMut(BoundedLine<'_>) -> Result<(), E>,
{
    let trimmed = trim_ascii_whitespace(buf);
    if trimmed.is_empty() {
        return Ok(());
    }
    match std::str::from_utf8(trimmed) {
        Ok(line) => on_line(BoundedLine::Valid(line)),
        Err(_) => on_line(BoundedLine::InvalidUtf8),
    }
}

/// Faz parsing de uma linha JSON retornando tanto o objeto JSON original quanto o `LogEvent`.
pub(crate) fn parse_ndjson_with_map(
    line: &str,
) -> Option<(serde_json::Map<String, Value>, LogEvent)> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    let Value::Object(map) = serde_json::from_str::<Value>(trimmed).ok()? else {
        return None;
    };

    let event = map_to_log_event(&map, trimmed.len());
    Some((map, event))
}

pub(crate) fn map_to_log_event(map: &serde_json::Map<String, Value>, raw_bytes: usize) -> LogEvent {
    map_to_log_event_impl(map, raw_bytes, true)
}

/// Versão enxuta para o hot path do proxy (não aloca `attributes`, pois `LogReducer` não usa).
pub(crate) fn map_to_log_event_light(
    map: &serde_json::Map<String, Value>,
    raw_bytes: usize,
) -> LogEvent {
    map_to_log_event_impl(map, raw_bytes, false)
}

fn map_to_log_event_impl(
    map: &serde_json::Map<String, Value>,
    raw_bytes: usize,
    measure_attributes: bool,
) -> LogEvent {
    let message = find_string_field(map, MESSAGE_KEYS).unwrap_or_default();
    let severity = find_string_field(map, LEVEL_KEYS)
        .and_then(|lvl| Severity::parse(&lvl))
        .unwrap_or(Severity::Info);
    let service = find_string_field(map, SERVICE_KEYS)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_owned());
    let timestamp_ms = find_timestamp_ms(map);

    let mut attributes = Vec::new();
    if measure_attributes {
        for (key, val) in map {
            if is_core_field(key) {
                continue;
            }
            let byte_len = key.len() + 3 + serialized_byte_len(val);
            attributes.push(AttributeSize {
                key: key.clone(),
                byte_len,
            });
        }
    }

    LogEvent {
        timestamp_ms,
        service,
        severity,
        message,
        raw_bytes,
        attributes,
    }
}

fn trim_ascii_whitespace(mut slice: &[u8]) -> &[u8] {
    while let Some(&first) = slice.first() {
        if first.is_ascii_whitespace() {
            slice = &slice[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = slice.last() {
        if last.is_ascii_whitespace() {
            slice = &slice[..slice.len() - 1];
        } else {
            break;
        }
    }
    slice
}

fn find_string_field(map: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    for &key in keys {
        if let Some(val) = map.get(key) {
            match val {
                Value::String(s) => return Some(s.clone()),
                Value::Number(n) => return Some(n.to_string()),
                Value::Bool(b) => return Some(b.to_string()),
                _ => {}
            }
        }
    }
    None
}

fn find_timestamp_ms(map: &serde_json::Map<String, Value>) -> Option<i64> {
    for &key in TIMESTAMP_KEYS {
        if let Some(Value::Number(n)) = map.get(key)
            && let Some(ts) = n.as_i64()
        {
            return Some(ts);
        }
    }
    None
}

fn is_core_field(key: &str) -> bool {
    MESSAGE_KEYS.contains(&key)
        || LEVEL_KEYS.contains(&key)
        || SERVICE_KEYS.contains(&key)
        || TIMESTAMP_KEYS.contains(&key)
}

/// Conta o número exato de bytes JSON serializados sem alocar `String` intermediária.
fn serialized_byte_len(val: &Value) -> usize {
    struct ByteCounter(usize);
    impl Write for ByteCounter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let mut counter = ByteCounter(0);
    let _ = serde_json::to_writer(&mut counter, val);
    counter.0
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use siftlog_core::analyzer::AnalyzerConfig;
    use siftlog_core::model::Severity;
    use siftlog_core::pricing::{PricingProfile, Vendor};

    use super::*;

    #[test]
    fn parses_standard_and_aliased_json_fields_and_measures_extra_attributes() {
        let line = r#"{"ts":1700000000123,"app":"checkout-api","lvl":"warning","msg":"Slow query duration=840ms","kubernetes":{"pod":"checkout-7f9","namespace":"prod"},"trace_id":"abc123"}"#;
        let ev = parse_ndjson_line(line).unwrap();

        assert_eq!(ev.timestamp_ms, Some(1_700_000_000_123));
        assert_eq!(ev.service, "checkout-api");
        assert_eq!(ev.severity, Severity::Warn);
        assert_eq!(ev.message, "Slow query duration=840ms");
        assert_eq!(ev.raw_bytes, line.len());

        let k8s_attr = ev
            .attributes
            .iter()
            .find(|a| a.key == "kubernetes")
            .unwrap();
        assert!(k8s_attr.byte_len > 30);
        assert!(ev.attributes.iter().any(|a| a.key == "trace_id"));
        assert!(!ev.attributes.iter().any(|a| a.key == "msg"));
    }

    #[test]
    fn rejects_non_object_or_invalid_json_without_panicking() {
        assert!(parse_ndjson_line("{not json").is_none());
        assert!(parse_ndjson_line("[1, 2, 3]").is_none());
        assert!(parse_ndjson_line("\"just a string\"").is_none());
    }

    #[test]
    fn streams_ndjson_counting_malformed_and_oversized_lines_safely() {
        let valid1 = r#"{"service":"api","level":"INFO","message":"GET /healthz ok"}"#;
        let malformed = "{broken json";
        let oversized = format!(
            r#"{{"service":"api","level":"INFO","message":"{}"}}"#,
            "x".repeat(300)
        );
        let valid2 = r#"{"service":"api","level":"ERROR","message":"DB timeout"}"#;

        let payload = format!("{valid1}\n\n{malformed}\n{oversized}\n{valid2}\n");
        let mut analyzer = FinOpsAnalyzer::new(AnalyzerConfig::default()).unwrap();

        let inspected =
            ingest_ndjson_reader(Cursor::new(payload.as_bytes()), &mut analyzer, 128).unwrap();
        let report = analyzer.build_report(&PricingProfile::for_vendor(Vendor::Datadog), 10);

        assert_eq!(inspected, 4);
        assert_eq!(report.total_events, 2);
        assert_eq!(report.malformed_lines, 2);
    }
}
