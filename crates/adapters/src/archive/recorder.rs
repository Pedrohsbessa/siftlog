use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use flate2::Compression;
use flate2::write::GzEncoder;
use siftlog_core::model::{LogEvent, Severity};
use thiserror::Error;

use crate::archive::manifest::{SegmentMetadata, append_manifest, load_manifest};

const MAX_SERVICES_IN_ZONE_MAP: usize = 256;

#[derive(Debug, Error)]
pub enum ArchiveError {
    #[error("erro de I/O no Flight Recorder: {0}")]
    Io(#[from] io::Error),
    #[error("max_events_per_segment deve ser >= 1")]
    InvalidMaxEvents,
    #[error("max_raw_bytes_per_segment deve ser >= 256")]
    InvalidMaxRawBytes,
}

/// Configuração de rotação e compressão do *Flight Recorder*.
#[derive(Debug, Clone)]
pub struct ArchiveConfig {
    pub dir: PathBuf,
    pub max_events_per_segment: u64,
    pub max_raw_bytes_per_segment: u64,
    pub compression_level: u32,
}

impl ArchiveConfig {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            max_events_per_segment: 10_000,
            max_raw_bytes_per_segment: 8 * 1024 * 1024,
            compression_level: 3,
        }
    }
}

/// Estatísticas consolidadas de arquivamento lossless.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveStats {
    pub segments_written: u64,
    pub events_archived: u64,
    pub raw_bytes: u64,
    pub compressed_bytes: u64,
}

impl ArchiveStats {
    pub fn compression_savings_pct(&self) -> f64 {
        if self.raw_bytes == 0 {
            0.0
        } else {
            (self.raw_bytes.saturating_sub(self.compressed_bytes) as f64) * 100.0
                / (self.raw_bytes as f64)
        }
    }
}

struct ActiveSegment {
    tmp_path: PathBuf,
    final_path: PathBuf,
    file_name: String,
    encoder: GzEncoder<BufWriter<File>>,
    event_count: u64,
    raw_bytes: u64,
    min_timestamp_ms: Option<i64>,
    max_timestamp_ms: Option<i64>,
    services: BTreeSet<String>,
    max_severity: Severity,
}

/// Gravador lossless de logs brutos em segmentos `.jsonl.gz` atômicos + `manifest.jsonl`.
pub struct FlightRecorder {
    config: ArchiveConfig,
    next_seq: u64,
    active: Option<ActiveSegment>,
    stats: ArchiveStats,
}

impl std::fmt::Debug for FlightRecorder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FlightRecorder")
            .field("dir", &self.config.dir)
            .field("next_seq", &self.next_seq)
            .field("has_active_segment", &self.active.is_some())
            .field("stats", &self.stats)
            .finish()
    }
}

impl FlightRecorder {
    pub fn open(config: ArchiveConfig) -> Result<Self, ArchiveError> {
        if config.max_events_per_segment == 0 {
            return Err(ArchiveError::InvalidMaxEvents);
        }
        if config.max_raw_bytes_per_segment < 256 {
            return Err(ArchiveError::InvalidMaxRawBytes);
        }

        fs::create_dir_all(&config.dir)?;
        let existing = load_manifest(&config.dir)?;
        let next_seq = (existing.len() as u64) + 1;

        Ok(Self {
            config,
            next_seq,
            active: None,
            stats: ArchiveStats::default(),
        })
    }

    pub const fn stats(&self) -> ArchiveStats {
        self.stats
    }

    /// Grava uma linha JSON bruta (sem `\n` final) no segmento ativo e rotaciona se atingir o limite.
    pub fn append(
        &mut self,
        raw_line: &[u8],
        event: &LogEvent,
    ) -> Result<Option<SegmentMetadata>, ArchiveError> {
        if self.active.is_none() {
            self.open_new_segment(event.timestamp_ms)?;
        }

        let should_rotate = if let Some(seg) = self.active.as_mut() {
            seg.encoder.write_all(raw_line)?;
            seg.encoder.write_all(b"\n")?;
            seg.event_count += 1;
            seg.raw_bytes += (raw_line.len() + 1) as u64;

            if let Some(ts) = event.timestamp_ms {
                seg.min_timestamp_ms = Some(seg.min_timestamp_ms.map_or(ts, |m| m.min(ts)));
                seg.max_timestamp_ms = Some(seg.max_timestamp_ms.map_or(ts, |m| m.max(ts)));
            }
            if seg.services.len() < MAX_SERVICES_IN_ZONE_MAP
                && !seg.services.contains(&event.service)
            {
                seg.services.insert(event.service.clone());
            }
            if event.severity > seg.max_severity {
                seg.max_severity = event.severity;
            }

            seg.event_count >= self.config.max_events_per_segment
                || seg.raw_bytes >= self.config.max_raw_bytes_per_segment
        } else {
            false
        };

        if should_rotate {
            self.seal_active_segment()
        } else {
            Ok(None)
        }
    }

    /// Fecha atomicamente qualquer segmento aberto, registra no manifesto e retorna as estatísticas.
    pub fn finish(mut self) -> Result<ArchiveStats, ArchiveError> {
        let _ = self.seal_active_segment()?;
        Ok(self.stats)
    }

    fn open_new_segment(&mut self, first_ts: Option<i64>) -> Result<(), ArchiveError> {
        let stamp = first_ts.unwrap_or_else(current_epoch_ms);
        let file_name = format!("seg-{:06}-{stamp}.jsonl.gz", self.next_seq);
        self.next_seq += 1;

        let final_path = self.config.dir.join(&file_name);
        let tmp_path = self.config.dir.join(format!("{file_name}.tmp"));
        let file = File::create(&tmp_path)?;
        let writer = BufWriter::with_capacity(64 * 1024, file);
        let encoder = GzEncoder::new(writer, Compression::new(self.config.compression_level));

        self.active = Some(ActiveSegment {
            tmp_path,
            final_path,
            file_name,
            encoder,
            event_count: 0,
            raw_bytes: 0,
            min_timestamp_ms: None,
            max_timestamp_ms: None,
            services: BTreeSet::new(),
            max_severity: Severity::Trace,
        });
        Ok(())
    }

    fn seal_active_segment(&mut self) -> Result<Option<SegmentMetadata>, ArchiveError> {
        let Some(seg) = self.active.take() else {
            return Ok(None);
        };

        let mut buf_writer = seg.encoder.finish()?;
        buf_writer.flush()?;
        let file = buf_writer
            .into_inner()
            .map_err(|err| io::Error::other(err.to_string()))?;
        file.sync_data()?;
        let compressed_bytes = file.metadata()?.len();
        drop(file);

        // Promoção atômica: nenhum leitor vê segmento parcialmente gravado.
        fs::rename(&seg.tmp_path, &seg.final_path)?;

        let meta = SegmentMetadata {
            file_name: seg.file_name,
            event_count: seg.event_count,
            raw_bytes: seg.raw_bytes,
            compressed_bytes,
            min_timestamp_ms: seg.min_timestamp_ms,
            max_timestamp_ms: seg.max_timestamp_ms,
            services: seg.services.into_iter().collect(),
            max_severity: seg.max_severity.as_str().to_owned(),
        };
        append_manifest(&self.config.dir, &meta)?;

        self.stats.segments_written += 1;
        self.stats.events_archived += meta.event_count;
        self.stats.raw_bytes += meta.raw_bytes;
        self.stats.compressed_bytes += meta.compressed_bytes;

        Ok(Some(meta))
    }
}

fn current_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    fn sample_event(service: &str, severity: Severity, ts: i64, msg: &str) -> (String, LogEvent) {
        let line = format!(
            r#"{{"timestamp":{ts},"service":"{service}","level":"{}","message":"{msg}"}}"#,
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
        (line, ev)
    }

    #[test]
    fn rotates_atomic_gzip_segments_and_updates_manifest_without_leftover_tmp() {
        let dir = TempDir::new().unwrap();
        let mut cfg = ArchiveConfig::new(dir.path());
        cfg.max_events_per_segment = 10;

        let mut recorder = FlightRecorder::open(cfg.clone()).unwrap();
        for i in 0..25 {
            let sev = if i == 22 {
                Severity::Error
            } else {
                Severity::Info
            };
            let svc = if i < 10 { "svc-a" } else { "svc-b" };
            let (line, ev) = sample_event(svc, sev, 1_000 + i * 100, &format!("msg #{i}"));
            recorder.append(line.as_bytes(), &ev).unwrap();
        }
        let stats = recorder.finish().unwrap();

        assert_eq!(stats.segments_written, 3);
        assert_eq!(stats.events_archived, 25);
        assert!(stats.compressed_bytes > 0 && stats.compressed_bytes < stats.raw_bytes);

        // Nenhum arquivo `.tmp` pode sobrar no diretório
        let tmp_files: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert_eq!(tmp_files.len(), 0);

        let manifest = load_manifest(dir.path()).unwrap();
        assert_eq!(manifest.len(), 3);
        assert_eq!(manifest[0].event_count, 10);
        assert_eq!(manifest[0].services, vec!["svc-a"]);
        assert_eq!(manifest[0].max_severity, "INFO");
        assert_eq!(manifest[2].event_count, 5);
        assert_eq!(manifest[2].max_severity, "ERROR");

        // Reabrir o mesmo diretório continua a sequência sem sobrescrever segmentos antigos
        let mut recorder2 = FlightRecorder::open(cfg).unwrap();
        let (line, ev) = sample_event("svc-c", Severity::Warn, 9_000, "after restart");
        recorder2.append(line.as_bytes(), &ev).unwrap();
        recorder2.finish().unwrap();

        let manifest_after = load_manifest(dir.path()).unwrap();
        assert_eq!(manifest_after.len(), 4);
        assert!(manifest_after[3].file_name.starts_with("seg-000004-"));
    }
}
