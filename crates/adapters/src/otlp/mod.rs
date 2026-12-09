//! Codec nativo OpenTelemetry OTLP/HTTP (`application/x-protobuf` via `prost` e `application/json`).

pub mod decode;
pub mod proto;

pub use decode::{
    DecodedSpan, OtlpDecodeError, decode_otlp_logs_json, decode_otlp_logs_protobuf,
    decode_otlp_traces_json, decode_otlp_traces_protobuf,
};
