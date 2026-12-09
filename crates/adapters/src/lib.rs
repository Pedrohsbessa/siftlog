#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Adaptadores de entrada, saída e geração de dados do `siftlog`.

pub mod archive;
pub mod filter;
pub mod generator;
pub mod ndjson;
pub mod otlp;
pub mod policy_config;
pub mod proxy;
