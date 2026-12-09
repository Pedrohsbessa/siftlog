use std::fs::File;
use std::io::{self, BufReader, Write};
use std::path::Path;
use std::time::Duration;

use flate2::read::GzDecoder;
use thiserror::Error;

use crate::archive::manifest::{ReplayQuery, load_manifest};
use crate::ndjson::{BoundedLine, IngestError, for_each_bounded_line, parse_ndjson_line};
use crate::proxy::pipeline::UpstreamFormat;

#[derive(Debug, Error)]
pub enum ReplayError {
    #[error("erro de I/O durante replay: {0}")]
    Io(#[from] io::Error),
    #[error(transparent)]
    Ingest(#[from] IngestError),
    #[error("erro HTTP ao reenviar lote de replay: {0}")]
    Http(#[from] reqwest::Error),
    #[error("upstream rejeitou lote de replay com status HTTP {0}")]
    UpstreamStatus(u16),
}

/// Métricas de execução do `siftlog replay` (incluindo eficiência do *segment pruning*).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ReplayOutcome {
    pub segments_total: usize,
    pub segments_scanned: usize,
    pub segments_pruned: usize,
    pub events_scanned: u64,
    pub events_matched: u64,
    pub bytes_emitted: u64,
}

/// Consulta segmentos `.jsonl.gz` aplicando *zone-map pruning* e escreve linhas correspondentes em `writer`.
pub fn replay_archive<W: Write>(
    archive_dir: &Path,
    query: &ReplayQuery,
    mut writer: W,
    max_line_bytes: usize,
) -> Result<ReplayOutcome, ReplayError> {
    let mut outcome = ReplayOutcome::default();
    let segments = load_manifest(archive_dir)?;
    outcome.segments_total = segments.len();

    for seg in &segments {
        if limit_reached(query, outcome.events_matched) {
            break;
        }
        if !seg.might_match(query) {
            outcome.segments_pruned += 1;
            continue;
        }

        outcome.segments_scanned += 1;
        let seg_path = archive_dir.join(&seg.file_name);
        let file = File::open(&seg_path)?;
        let decoder = GzDecoder::new(BufReader::with_capacity(64 * 1024, file));
        let reader = BufReader::with_capacity(64 * 1024, decoder);

        for_each_bounded_line(reader, max_line_bytes, |item| -> Result<(), ReplayError> {
            if limit_reached(query, outcome.events_matched) {
                return Ok(());
            }
            let BoundedLine::Valid(line) = item else {
                return Ok(());
            };
            outcome.events_scanned += 1;
            let Some(event) = parse_ndjson_line(line) else {
                return Ok(());
            };
            if query.matches_event(&event) {
                writer.write_all(line.as_bytes())?;
                writer.write_all(b"\n")?;
                outcome.events_matched += 1;
                outcome.bytes_emitted += (line.len() + 1) as u64;
            }
            Ok(())
        })?;
    }

    writer.flush()?;
    Ok(outcome)
}

/// Reenvia logs recuperados do arquivo frio em micro-batches HTTP para reidratação de incidentes.
pub async fn replay_to_http(
    archive_dir: &Path,
    query: &ReplayQuery,
    target_url: &str,
    format: UpstreamFormat,
    batch_size: usize,
    max_line_bytes: usize,
) -> Result<ReplayOutcome, ReplayError> {
    let mut matched_lines: Vec<Vec<u8>> = Vec::new();
    let mut outcome = ReplayOutcome::default();
    let segments = load_manifest(archive_dir)?;
    outcome.segments_total = segments.len();

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()?;
    let effective_batch = batch_size.max(1);

    for seg in &segments {
        if limit_reached(query, outcome.events_matched) {
            break;
        }
        if !seg.might_match(query) {
            outcome.segments_pruned += 1;
            continue;
        }

        outcome.segments_scanned += 1;
        let seg_path = archive_dir.join(&seg.file_name);
        let file = File::open(&seg_path)?;
        let decoder = GzDecoder::new(BufReader::with_capacity(64 * 1024, file));
        let reader = BufReader::with_capacity(64 * 1024, decoder);

        for_each_bounded_line(reader, max_line_bytes, |item| -> Result<(), ReplayError> {
            if limit_reached(query, outcome.events_matched) {
                return Ok(());
            }
            let BoundedLine::Valid(line) = item else {
                return Ok(());
            };
            outcome.events_scanned += 1;
            let Some(event) = parse_ndjson_line(line) else {
                return Ok(());
            };
            if query.matches_event(&event) {
                matched_lines.push(line.as_bytes().to_vec());
                outcome.events_matched += 1;
                outcome.bytes_emitted += (line.len() + 1) as u64;
            }
            Ok(())
        })?;

        while matched_lines.len() >= effective_batch {
            let chunk: Vec<Vec<u8>> = matched_lines.drain(..effective_batch).collect();
            post_replay_chunk(&client, target_url, &chunk, format).await?;
        }
    }

    if !matched_lines.is_empty() {
        post_replay_chunk(&client, target_url, &matched_lines, format).await?;
    }

    Ok(outcome)
}

const fn limit_reached(query: &ReplayQuery, matched: u64) -> bool {
    match query.limit {
        Some(max) => matched >= max,
        None => false,
    }
}

async fn post_replay_chunk(
    client: &reqwest::Client,
    target_url: &str,
    lines: &[Vec<u8>],
    format: UpstreamFormat,
) -> Result<(), ReplayError> {
    let (body, content_type) = match format {
        UpstreamFormat::Ndjson => {
            let mut out = Vec::new();
            for line in lines {
                out.extend_from_slice(line);
                out.push(b'\n');
            }
            (out, "application/x-ndjson")
        }
        UpstreamFormat::JsonArray => {
            let mut out = Vec::new();
            out.push(b'[');
            for (idx, line) in lines.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(line);
            }
            out.push(b']');
            (out, "application/json")
        }
    };

    let resp = client
        .post(target_url)
        .header(reqwest::header::CONTENT_TYPE, content_type)
        .body(body)
        .send()
        .await?;

    if !resp.status().is_success() {
        return Err(ReplayError::UpstreamStatus(resp.status().as_u16()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use siftlog_core::model::{LogEvent, Severity};
    use tempfile::TempDir;

    use super::*;
    use crate::archive::recorder::{ArchiveConfig, FlightRecorder};
    use crate::ndjson::DEFAULT_MAX_LINE_BYTES;

    fn write_record(
        recorder: &mut FlightRecorder,
        service: &str,
        severity: Severity,
        ts: i64,
        msg: &str,
    ) {
        let line = format!(
            r#"{{"timestamp":{ts},"service":"{service}","level":"{}","message":"{msg}","extra_blob":"kept_lossless"}}"#,
            severity.as_str()
        );
        let ev = LogEvent {
            timestamp_ms: Some(ts),
            service: service.to_owned(),
            severity,
            message: msg.to_owned(),
            raw_bytes: line.len(),
            attributes: Vec::new(),
        };
        recorder.append(line.as_bytes(), &ev).unwrap();
    }

    #[test]
    fn replays_lossless_records_pruning_non_matching_segments_and_honoring_limit() {
        let dir = TempDir::new().unwrap();
        let mut cfg = ArchiveConfig::new(dir.path());
        cfg.max_events_per_segment = 5;

        let mut recorder = FlightRecorder::open(cfg).unwrap();
        // Segmento 1: svc-a INFO (t=1000..1400)
        for i in 0..5 {
            write_record(
                &mut recorder,
                "svc-a",
                Severity::Info,
                1_000 + i * 100,
                "ok",
            );
        }
        // Segmento 2: svc-b INFO (t=2000..2400)
        for i in 0..5 {
            write_record(
                &mut recorder,
                "svc-b",
                Severity::Info,
                2_000 + i * 100,
                "ok",
            );
        }
        // Segmento 3: svc-b ERROR (t=3000..3400)
        for i in 0..5 {
            write_record(
                &mut recorder,
                "svc-b",
                Severity::Error,
                3_000 + i * 100,
                &format!("DEADLINE_EXCEEDED req={i}"),
            );
        }
        recorder.finish().unwrap();

        // Consulta filtrando svc-b + ERROR -> deve podar 2 dos 3 segmentos sem nem abrir!
        let query = ReplayQuery {
            service: Some("svc-b".to_owned()),
            min_severity: Some(Severity::Error),
            contains: Some("deadline".to_owned()),
            ..Default::default()
        };
        let mut out = Vec::new();
        let outcome = replay_archive(dir.path(), &query, &mut out, DEFAULT_MAX_LINE_BYTES).unwrap();

        assert_eq!(outcome.segments_total, 3);
        assert_eq!(outcome.segments_pruned, 2);
        assert_eq!(outcome.segments_scanned, 1);
        assert_eq!(outcome.events_scanned, 5);
        assert_eq!(outcome.events_matched, 5);

        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.lines().count(), 5);
        assert!(text.contains("kept_lossless"));

        // Teste de --limit 2
        let limited_query = ReplayQuery {
            limit: Some(2),
            ..query
        };
        let mut out_limited = Vec::new();
        let limited = replay_archive(
            dir.path(),
            &limited_query,
            &mut out_limited,
            DEFAULT_MAX_LINE_BYTES,
        )
        .unwrap();
        assert_eq!(limited.events_matched, 2);
        assert_eq!(String::from_utf8(out_limited).unwrap().lines().count(), 2);
    }
}
