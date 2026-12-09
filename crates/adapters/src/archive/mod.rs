//! *Flight Recorder* lossless em segmentos `.jsonl.gz` rotacionados + `replay` com *segment pruning*.

pub mod manifest;
pub mod recorder;
pub mod replay;
pub mod retention;
pub mod s3;

pub use manifest::{ReplayQuery, SegmentMetadata, load_manifest};
pub use recorder::{ArchiveConfig, ArchiveError, ArchiveStats, FlightRecorder, SealedSegment};
pub use replay::{ReplayError, ReplayOutcome, replay_archive, replay_to_http};
pub use retention::{EvictionResult, RetentionPolicy};
pub use s3::{S3ArchiveConfig, S3Error, S3Uploader};
