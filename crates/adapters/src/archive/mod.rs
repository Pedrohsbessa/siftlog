//! *Flight Recorder* lossless em segmentos `.jsonl.gz` rotacionados + `replay` com *segment pruning*.

pub mod manifest;
pub mod recorder;
pub mod replay;

pub use manifest::{ReplayQuery, SegmentMetadata, load_manifest};
pub use recorder::{ArchiveConfig, ArchiveError, ArchiveStats, FlightRecorder};
pub use replay::{ReplayError, ReplayOutcome, replay_archive, replay_to_http};
