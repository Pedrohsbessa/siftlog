use std::io::{self, BufRead, Write};

use serde::Serialize;
use siftlog_core::policy::PolicySet;
use siftlog_core::ports::{AggregatedSummary, AlertNotifier, ManualClock};
use siftlog_core::reducer::{EventDecision, LogReducer, ReducerConfig, ReducerError, ReducerStats};
use thiserror::Error;

use crate::archive::{ArchiveConfig, ArchiveError, ArchiveStats, FlightRecorder};
use crate::ndjson::{BoundedLine, IngestError, for_each_bounded_line, parse_ndjson_with_map};

#[derive(Debug, Error)]
pub enum FilterError {
    #[error(transparent)]
    Ingest(#[from] IngestError),
    #[error(transparent)]
    Reducer(#[from] ReducerError),
    #[error(transparent)]
    Archive(#[from] ArchiveError),
    #[error("erro de I/O ao escrever logs filtrados: {0}")]
    Io(#[from] io::Error),
    #[error("erro ao serializar registro filtrado: {0}")]
    Serialize(#[from] serde_json::Error),
}

/// Opções do pipeline streaming de filtragem NDJSON.
#[derive(Debug, Clone)]
pub struct FilterOptions {
    pub reducer: ReducerConfig,
    pub max_line_bytes: usize,
    /// Chaves JSON de topo a remover de eventos pass-through (ex.: `kubernetes`, `captured_headers`).
    pub drop_attributes: Vec<String>,
    /// Políticas declarativas opcionais por serviço (`siftlog.toml`).
    pub policies: PolicySet,
    /// Diretório opcional do *Flight Recorder* para arquivar 100% dos logs brutos comprimidos.
    pub archive: Option<ArchiveConfig>,
}

/// Resultado consolidado após filtrar um stream NDJSON completo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FilterOutcome {
    pub stats: ReducerStats,
    pub output_bytes: u64,
    pub malformed_lines: u64,
    pub dropped_attribute_hits: u64,
    pub archive_stats: Option<ArchiveStats>,
}

#[derive(Serialize)]
struct SummaryJson<'a> {
    siftlog_summary: bool,
    timestamp: i64,
    service: &'a str,
    level: &'static str,
    template: &'a str,
    count: u64,
    original_bytes: u64,
    first_seen_ms: i64,
    last_seen_ms: i64,
    sample_message: &'a str,
}

/// Filtra um stream NDJSON aplicando redução temporal, *Spike Circuit Breaker* e remoção de atributos.
pub fn filter_ndjson_stream<R, W, N>(
    reader: R,
    mut writer: W,
    options: &FilterOptions,
    notifier: &mut N,
) -> Result<FilterOutcome, FilterError>
where
    R: BufRead,
    W: Write,
    N: AlertNotifier,
{
    let mut reducer = LogReducer::with_policies(
        options.reducer,
        options.policies.clone(),
        ManualClock::new(0),
    )?;
    let mut recorder = match &options.archive {
        Some(cfg) => Some(FlightRecorder::open(cfg.clone())?),
        None => None,
    };

    let mut clock_initialized = false;
    let mut output_bytes = 0_u64;
    let mut malformed_lines = 0_u64;
    let mut dropped_attribute_hits = 0_u64;

    for_each_bounded_line(
        reader,
        options.max_line_bytes,
        |item| -> Result<(), FilterError> {
            let line = match item {
                BoundedLine::Valid(s) => s,
                BoundedLine::Oversized | BoundedLine::InvalidUtf8 => {
                    malformed_lines += 1;
                    return Ok(());
                }
            };

            let Some((mut map, event)) = parse_ndjson_with_map(line) else {
                malformed_lines += 1;
                return Ok(());
            };

            // Cold Path lossless: arquiva 100% da linha bruta antes de reduzir ou remover atributos.
            if let Some(rec) = recorder.as_mut() {
                rec.append(line.as_bytes(), &event)?;
            }

            advance_event_clock(reducer.clock(), event.timestamp_ms, &mut clock_initialized);

            let (decision, flushed) = reducer.process(&event, notifier);
            for summary in &flushed {
                output_bytes += write_summary(&mut writer, summary)?;
            }

            if matches!(decision, EventDecision::PassThrough { .. }) {
                if reducer
                    .policies()
                    .has_drop_attributes_for(&event.service, &options.drop_attributes)
                {
                    for key in reducer
                        .policies()
                        .drop_attributes_for(&event.service, &options.drop_attributes)
                    {
                        if map.remove(key).is_some() {
                            dropped_attribute_hits += 1;
                        }
                    }
                    let encoded = serde_json::to_vec(&map)?;
                    writer.write_all(&encoded)?;
                    writer.write_all(b"\n")?;
                    output_bytes += (encoded.len() + 1) as u64;
                } else {
                    writer.write_all(line.as_bytes())?;
                    writer.write_all(b"\n")?;
                    output_bytes += (line.len() + 1) as u64;
                }
            }

            Ok(())
        },
    )?;

    for summary in &reducer.flush_all() {
        output_bytes += write_summary(&mut writer, summary)?;
    }
    writer.flush()?;

    let archive_stats = match recorder {
        Some(rec) => Some(rec.finish()?),
        None => None,
    };

    Ok(FilterOutcome {
        stats: *reducer.stats(),
        output_bytes,
        malformed_lines,
        dropped_attribute_hits,
        archive_stats,
    })
}

fn advance_event_clock(clock: &ManualClock, event_ts: Option<i64>, initialized: &mut bool) {
    match event_ts {
        Some(ts) if !*initialized => {
            clock.set_ms(ts);
            *initialized = true;
        }
        Some(ts) => clock.advance_to(ts),
        None => {
            clock.advance_by(1);
            *initialized = true;
        }
    }
}

fn write_summary<W: Write>(
    writer: &mut W,
    summary: &AggregatedSummary,
) -> Result<u64, FilterError> {
    let payload = SummaryJson {
        siftlog_summary: true,
        timestamp: summary.last_seen_ms,
        service: &summary.service,
        level: summary.severity.as_str(),
        template: &summary.template,
        count: summary.count,
        original_bytes: summary.total_bytes,
        first_seen_ms: summary.first_seen_ms,
        last_seen_ms: summary.last_seen_ms,
        sample_message: &summary.sample_message,
    };
    let encoded = serde_json::to_vec(&payload)?;
    writer.write_all(&encoded)?;
    writer.write_all(b"\n")?;
    Ok((encoded.len() + 1) as u64)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::io::Cursor;

    use serde_json::Value;
    use siftlog_core::ports::VecNotifier;
    use siftlog_core::spike::SpikeConfig;

    use super::*;
    use crate::ndjson::DEFAULT_MAX_LINE_BYTES;

    #[test]
    fn filters_stream_stripping_bloated_attributes_and_emitting_summaries() {
        let mut input = String::new();
        // 30 healthchecks INFO ao longo de 30s (janela = 10s -> 1 novidade + resumos)
        for i in 0..30 {
            let ts = 1_700_000_000_000_i64 + i * 1_000;
            let _ = writeln!(
                input,
                r#"{{"timestamp":{ts},"service":"api","level":"INFO","message":"GET /healthz ok latency={i}ms","docker_labels":{{"huge":"blob"}}}}"#
            );
        }
        // 2 erros que devem passar 100% intactos (mas sem docker_labels)
        input.push_str(
            r#"{"timestamp":1700000031000,"service":"api","level":"ERROR","message":"DB timeout","docker_labels":{"huge":"blob"}}"#,
        );
        input.push('\n');
        input.push_str("{broken\n");

        let options = FilterOptions {
            reducer: ReducerConfig {
                window_ms: 10_000,
                spike: SpikeConfig {
                    hard_cap_per_bucket: 500,
                    ..Default::default()
                },
                ..Default::default()
            },
            max_line_bytes: DEFAULT_MAX_LINE_BYTES,
            drop_attributes: vec!["docker_labels".to_owned()],
            policies: PolicySet::default(),
            archive: None,
        };

        let mut output = Vec::new();
        let mut notifier = VecNotifier::default();
        let outcome = filter_ndjson_stream(
            Cursor::new(input.as_bytes()),
            &mut output,
            &options,
            &mut notifier,
        )
        .unwrap();

        assert_eq!(outcome.stats.input_events, 31);
        assert_eq!(outcome.malformed_lines, 1);
        assert_eq!(outcome.stats.passed_through, 2); // 1 novidade INFO + 1 ERROR
        assert_eq!(outcome.stats.aggregated_events, 29);
        assert!(outcome.stats.emitted_summaries >= 3);
        assert_eq!(outcome.dropped_attribute_hits, 2);
        assert!(outcome.output_bytes < input.len() as u64);

        let lines: Vec<Value> = String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();

        // Nenhuma linha emitida deve conter o atributo removido
        assert!(lines.iter().all(|v| v.get("docker_labels").is_none()));
        // Deve haver resumos agregados marcados com siftlog_summary = true
        assert!(
            lines
                .iter()
                .any(|v| v["siftlog_summary"] == Value::Bool(true))
        );
        // O erro deve estar preservado
        assert!(lines.iter().any(|v| v["level"] == "ERROR"));
    }
}
