#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Domínio puro de `FinOps` para observabilidade do `siftlog`.

pub mod analyzer;
pub mod drain;
pub mod model;
pub mod policy;
pub mod ports;
pub mod pricing;
pub mod reducer;
pub mod spike;
pub mod tokenizer;
pub mod trace;
