use std::fs;
use std::io;
use std::path::Path;

use crate::archive::manifest::{SegmentMetadata, load_manifest, rewrite_manifest};

/// Política de retenção automática do *Flight Recorder* local (previne disco cheio).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RetentionPolicy {
    /// Limite máximo de bytes comprimidos retidos em disco (mantém ao menos o segmento mais recente).
    pub max_total_bytes: Option<u64>,
    /// Quantidade máxima de segmentos `.jsonl.gz` mantidos simultaneamente.
    pub max_segments: Option<usize>,
    /// Idade máxima em milissegundos baseada em `max_timestamp_ms` relativa a `now_ms`.
    pub max_age_ms: Option<i64>,
}

impl RetentionPolicy {
    pub const fn is_configured(&self) -> bool {
        self.max_total_bytes.is_some() || self.max_segments.is_some() || self.max_age_ms.is_some()
    }
}

/// Resultado da execução da política de retenção.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EvictionResult {
    pub segments_evicted: u64,
    pub bytes_evicted: u64,
}

/// Aplica a política de retenção reescrevendo `manifest.jsonl` atomicamente antes de remover arquivos.
pub fn enforce_retention(
    archive_dir: &Path,
    policy: RetentionPolicy,
    now_ms: i64,
) -> io::Result<EvictionResult> {
    if !policy.is_configured() {
        return Ok(EvictionResult::default());
    }

    let segments = load_manifest(archive_dir)?;
    let to_evict = select_evictions(&segments, policy, now_ms);
    if to_evict.is_empty() {
        return Ok(EvictionResult::default());
    }

    let mut evicted_mask = vec![false; segments.len()];
    for &idx in &to_evict {
        if let Some(slot) = evicted_mask.get_mut(idx) {
            *slot = true;
        }
    }

    let mut kept = Vec::with_capacity(segments.len().saturating_sub(to_evict.len()));
    let mut removed_files = Vec::with_capacity(to_evict.len());
    let mut result = EvictionResult::default();

    for (idx, seg) in segments.into_iter().enumerate() {
        if evicted_mask[idx] {
            result.segments_evicted += 1;
            result.bytes_evicted += seg.compressed_bytes;
            removed_files.push(seg.file_name);
        } else {
            kept.push(seg);
        }
    }

    // 1. Primeiro atualiza o manifesto atomicamente (leitores concorrentes nunca veem arquivo deletado).
    rewrite_manifest(archive_dir, &kept)?;

    // 2. Depois remove os arquivos `.jsonl.gz` expirados do disco.
    for file_name in removed_files {
        let path = archive_dir.join(file_name);
        if let Err(err) = fs::remove_file(&path)
            && err.kind() != io::ErrorKind::NotFound
        {
            return Err(err);
        }
    }

    Ok(result)
}

/// Decide quais índices de segmentos devem ser removidos (sempre preserva o segmento mais recente).
pub(crate) fn select_evictions(
    segments: &[SegmentMetadata],
    policy: RetentionPolicy,
    now_ms: i64,
) -> Vec<usize> {
    if segments.len() <= 1 || !policy.is_configured() {
        return Vec::new();
    }

    let newest_idx = segments.len() - 1;
    let mut evicted = vec![false; segments.len()];
    let mut remaining_count = segments.len();
    let mut remaining_bytes: u64 = segments.iter().map(|s| s.compressed_bytes).sum();

    // Regra 1: TTL (idade máxima baseada em max_timestamp_ms).
    if let Some(max_age) = policy.max_age_ms.filter(|&v| v > 0) {
        let cutoff = now_ms.saturating_sub(max_age);
        for (idx, seg) in segments.iter().enumerate().take(newest_idx) {
            if seg.max_timestamp_ms.is_some_and(|max_ts| max_ts < cutoff) {
                evicted[idx] = true;
                remaining_count -= 1;
                remaining_bytes = remaining_bytes.saturating_sub(seg.compressed_bytes);
            }
        }
    }

    // Regra 2 e 3: limite de quantidade de segmentos e de bytes comprimidos (do mais antigo ao mais novo).
    let min_keep = policy.max_segments.map_or(usize::MAX, |n| n.max(1));
    let max_bytes = policy.max_total_bytes.unwrap_or(u64::MAX);

    for (idx, seg) in segments.iter().enumerate().take(newest_idx) {
        if evicted[idx] {
            continue;
        }
        if remaining_count > min_keep || remaining_bytes > max_bytes {
            evicted[idx] = true;
            remaining_count -= 1;
            remaining_bytes = remaining_bytes.saturating_sub(seg.compressed_bytes);
        } else {
            break;
        }
    }

    evicted
        .into_iter()
        .enumerate()
        .filter_map(|(idx, drop)| drop.then_some(idx))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;
    use crate::archive::manifest::{append_manifest, load_manifest};

    fn meta(seq: usize, bytes: u64, max_ts: i64) -> SegmentMetadata {
        SegmentMetadata {
            file_name: format!("seg-{seq:06}-{max_ts}.jsonl.gz"),
            event_count: 100,
            raw_bytes: bytes * 5,
            compressed_bytes: bytes,
            min_timestamp_ms: Some(max_ts - 1_000),
            max_timestamp_ms: Some(max_ts),
            services: vec!["svc".to_owned()],
            max_severity: "INFO".to_owned(),
        }
    }

    #[test]
    fn selects_evictions_by_max_segments_max_bytes_and_ttl_keeping_newest() {
        let segs = vec![
            meta(1, 1_000, 10_000),
            meta(2, 1_000, 20_000),
            meta(3, 1_000, 30_000),
            meta(4, 1_000, 40_000),
        ];

        assert_eq!(
            select_evictions(
                &segs,
                RetentionPolicy {
                    max_segments: Some(2),
                    ..Default::default()
                },
                50_000
            ),
            vec![0, 1]
        );

        assert_eq!(
            select_evictions(
                &segs,
                RetentionPolicy {
                    max_total_bytes: Some(2_500),
                    ..Default::default()
                },
                50_000
            ),
            vec![0, 1]
        );

        assert_eq!(
            select_evictions(
                &segs,
                RetentionPolicy {
                    max_age_ms: Some(25_000),
                    ..Default::default()
                },
                50_000
            ),
            vec![0, 1]
        );

        assert_eq!(
            select_evictions(
                &segs,
                RetentionPolicy {
                    max_total_bytes: Some(100),
                    ..Default::default()
                },
                50_000
            ),
            vec![0, 1, 2]
        );
    }

    #[test]
    fn enforces_retention_atomically_updating_manifest_and_deleting_files() {
        let dir = TempDir::new().unwrap();
        for seq in 1..=4_usize {
            let m = meta(seq, 1_000, i64::try_from(seq).unwrap() * 10_000);
            fs::write(dir.path().join(&m.file_name), vec![b'z'; 1_000]).unwrap();
            append_manifest(dir.path(), &m).unwrap();
        }

        let res = enforce_retention(
            dir.path(),
            RetentionPolicy {
                max_segments: Some(2),
                ..Default::default()
            },
            50_000,
        )
        .unwrap();

        assert_eq!(res.segments_evicted, 2);
        assert_eq!(res.bytes_evicted, 2_000);

        let kept = load_manifest(dir.path()).unwrap();
        assert_eq!(kept.len(), 2);
        assert!(kept[0].file_name.starts_with("seg-000003-"));
        assert!(kept[1].file_name.starts_with("seg-000004-"));

        assert!(!dir.path().join("seg-000001-10000.jsonl.gz").exists());
        assert!(!dir.path().join("seg-000002-20000.jsonl.gz").exists());
        assert!(dir.path().join("seg-000003-30000.jsonl.gz").exists());
        assert!(dir.path().join("seg-000004-40000.jsonl.gz").exists());
    }
}
