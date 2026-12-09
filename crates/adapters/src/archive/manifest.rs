use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};
use siftlog_core::model::{LogEvent, Severity};

pub const MANIFEST_FILE_NAME: &str = "manifest.jsonl";

/// Metadados (*zone maps*) de um segmento imutável `.jsonl.gz` no arquivo frio.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentMetadata {
    pub file_name: String,
    pub event_count: u64,
    pub raw_bytes: u64,
    pub compressed_bytes: u64,
    pub min_timestamp_ms: Option<i64>,
    pub max_timestamp_ms: Option<i64>,
    pub services: Vec<String>,
    pub max_severity: String,
}

impl SegmentMetadata {
    /// Retorna `false` se o segmento certamente não contém nenhum evento compatível com `query`.
    pub fn might_match(&self, query: &ReplayQuery) -> bool {
        if let (Some(from), Some(max_ts)) = (query.from_ms, self.max_timestamp_ms)
            && max_ts < from
        {
            return false;
        }
        if let (Some(to), Some(min_ts)) = (query.to_ms, self.min_timestamp_ms)
            && min_ts > to
        {
            return false;
        }
        if let Some(svc) = query.service.as_deref()
            && !self.services.iter().any(|s| s == svc)
        {
            return false;
        }
        if let Some(min_sev) = query.min_severity
            && let Some(max_sev) = Severity::parse(&self.max_severity)
            && max_sev < min_sev
        {
            return false;
        }
        true
    }
}

/// Filtro estruturado para consultas e reidratação no `siftlog replay`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReplayQuery {
    pub service: Option<String>,
    pub min_severity: Option<Severity>,
    pub from_ms: Option<i64>,
    pub to_ms: Option<i64>,
    pub contains: Option<String>,
    pub limit: Option<u64>,
}

impl ReplayQuery {
    /// Verifica se um `LogEvent` individual satisfaz todos os critérios da consulta.
    pub fn matches_event(&self, event: &LogEvent) -> bool {
        if let Some(svc) = self.service.as_deref()
            && event.service != svc
        {
            return false;
        }
        if let Some(min_sev) = self.min_severity
            && event.severity < min_sev
        {
            return false;
        }
        if let Some(from) = self.from_ms {
            let Some(ts) = event.timestamp_ms else {
                return false;
            };
            if ts < from {
                return false;
            }
        }
        if let Some(to) = self.to_ms {
            let Some(ts) = event.timestamp_ms else {
                return false;
            };
            if ts > to {
                return false;
            }
        }
        if let Some(needle) = self.contains.as_deref()
            && !contains_ignore_ascii_case(&event.message, needle)
        {
            return false;
        }
        true
    }
}

/// Valida que `file_name` é um nome de arquivo simples sem componentes de caminho (anti-path-traversal).
pub fn is_safe_segment_name(file_name: &str) -> bool {
    if file_name.is_empty()
        || file_name.contains('/')
        || file_name.contains('\\')
        || file_name.contains('\0')
    {
        return false;
    }
    let mut components = Path::new(file_name).components();
    matches!(components.next(), Some(Component::Normal(_))) && components.next().is_none()
}

/// Anexa um registro de segmento fechado ao `manifest.jsonl`.
pub fn append_manifest(archive_dir: &Path, meta: &SegmentMetadata) -> io::Result<()> {
    let manifest_path = archive_dir.join(MANIFEST_FILE_NAME);
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(manifest_path)?;
    let encoded =
        serde_json::to_vec(meta).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    file.write_all(&encoded)?;
    file.write_all(b"\n")?;
    file.sync_data()?;
    Ok(())
}

/// Reescreve `manifest.jsonl` atomicamente (`.tmp -> sync_data -> rename`) após poda de retenção.
pub fn rewrite_manifest(archive_dir: &Path, segments: &[SegmentMetadata]) -> io::Result<()> {
    let final_path = archive_dir.join(MANIFEST_FILE_NAME);
    let tmp_path = archive_dir.join(format!("{MANIFEST_FILE_NAME}.tmp"));
    let mut file = File::create(&tmp_path)?;
    for meta in segments {
        let encoded = serde_json::to_vec(meta)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        file.write_all(&encoded)?;
        file.write_all(b"\n")?;
    }
    file.sync_data()?;
    drop(file);
    std::fs::rename(&tmp_path, &final_path)?;
    Ok(())
}

/// Lê todos os segmentos válidos registrados no `manifest.jsonl`, rejeitando nomes inseguros.
pub fn load_manifest(archive_dir: &Path) -> io::Result<Vec<SegmentMetadata>> {
    let manifest_path = archive_dir.join(MANIFEST_FILE_NAME);
    if !manifest_path.exists() {
        return Ok(Vec::new());
    }
    let file = File::open(manifest_path)?;
    let reader = BufReader::new(file);
    let mut segments = Vec::new();
    for line in reader.lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(meta) = serde_json::from_str::<SegmentMetadata>(trimmed)
            && is_safe_segment_name(&meta.file_name)
        {
            segments.push(meta);
        }
    }
    Ok(segments)
}

fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_meta() -> SegmentMetadata {
        SegmentMetadata {
            file_name: "seg-000001-1765230000000.jsonl.gz".to_owned(),
            event_count: 500,
            raw_bytes: 200_000,
            compressed_bytes: 20_000,
            min_timestamp_ms: Some(1_000),
            max_timestamp_ms: Some(5_000),
            services: vec!["saker-grpc".to_owned(), "saker-runner".to_owned()],
            max_severity: "WARN".to_owned(),
        }
    }

    #[test]
    fn rejects_unsafe_segment_filenames_against_path_traversal() {
        assert!(is_safe_segment_name("seg-000001-1765230000000.jsonl.gz"));
        assert!(!is_safe_segment_name(""));
        assert!(!is_safe_segment_name("../secret.jsonl.gz"));
        assert!(!is_safe_segment_name("/etc/passwd"));
        assert!(!is_safe_segment_name("sub/seg.jsonl.gz"));
        assert!(!is_safe_segment_name("seg\\evil.jsonl.gz"));
        assert!(!is_safe_segment_name(".."));
    }

    #[test]
    fn prunes_segments_by_time_window_service_and_severity() {
        let meta = sample_meta();

        assert!(!meta.might_match(&ReplayQuery {
            from_ms: Some(6_000),
            ..Default::default()
        }));
        assert!(!meta.might_match(&ReplayQuery {
            to_ms: Some(999),
            ..Default::default()
        }));
        assert!(meta.might_match(&ReplayQuery {
            from_ms: Some(4_500),
            to_ms: Some(10_000),
            ..Default::default()
        }));

        assert!(!meta.might_match(&ReplayQuery {
            service: Some("saker-storage".to_owned()),
            ..Default::default()
        }));
        assert!(meta.might_match(&ReplayQuery {
            service: Some("saker-grpc".to_owned()),
            ..Default::default()
        }));

        assert!(!meta.might_match(&ReplayQuery {
            min_severity: Some(Severity::Error),
            ..Default::default()
        }));
        assert!(meta.might_match(&ReplayQuery {
            min_severity: Some(Severity::Warn),
            ..Default::default()
        }));
    }

    #[test]
    fn matches_individual_events_across_all_query_predicates() {
        let event = LogEvent {
            timestamp_ms: Some(2_500),
            service: "saker-grpc".to_owned(),
            severity: Severity::Error,
            message: "gRPC call failed status=DEADLINE_EXCEEDED".to_owned(),
            raw_bytes: 120,
            attributes: Vec::new(),
        };

        let matching = ReplayQuery {
            service: Some("saker-grpc".to_owned()),
            min_severity: Some(Severity::Warn),
            from_ms: Some(2_000),
            to_ms: Some(3_000),
            contains: Some("deadline_exceeded".to_owned()),
            limit: None,
        };
        assert!(matching.matches_event(&event));

        let wrong_substring = ReplayQuery {
            contains: Some("timeout".to_owned()),
            ..matching.clone()
        };
        assert!(!wrong_substring.matches_event(&event));

        let out_of_window = ReplayQuery {
            from_ms: Some(3_000),
            ..matching
        };
        assert!(!out_of_window.matches_event(&event));
    }
}
