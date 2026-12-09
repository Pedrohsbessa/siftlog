use std::io::Write;

use serde::Serialize;
use thiserror::Error;

const BASE_TIMESTAMP_MS: i64 = 1_765_200_000_000;
const TENANTS: &[&str] = &[
    "acme_corp",
    "beta_pay",
    "gamma_shop",
    "delta_bank",
    "omega_retail",
];
const METHODS: &[&str] = &["pix", "credit_card", "boleto"];
const REGIONS: &[&str] = &["sa-east-1", "us-east-1"];

#[derive(Debug, Error)]
pub enum GeneratorError {
    #[error("erro de I/O ao escrever logs sintéticos: {0}")]
    Io(#[from] std::io::Error),
    #[error("erro ao serializar log sintético: {0}")]
    Serialize(#[from] serde_json::Error),
}

#[derive(Serialize)]
struct K8sMetadata<'a> {
    cluster: &'static str,
    namespace: &'static str,
    pod_name: String,
    node_name: String,
    container_image: &'static str,
    annotations: K8sAnnotations<'a>,
}

#[derive(Serialize)]
struct K8sAnnotations<'a> {
    prometheus_scrape: &'static str,
    istio_sidecar_status: &'static str,
    deployment_revision: &'a str,
    team_owner: &'static str,
}

#[derive(Serialize)]
struct DebugHeaders {
    user_agent: &'static str,
    accept_encoding: &'static str,
    x_forwarded_for: String,
    x_amzn_trace_id: String,
}

#[derive(Serialize)]
struct SyntheticLog<'a> {
    timestamp: i64,
    service: &'static str,
    level: &'static str,
    message: String,
    region: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    kubernetes: Option<K8sMetadata<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    debug_headers: Option<DebugHeaders>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_id: Option<String>,
}

/// PRNG determinístico leve (`SplitMix64`) sem dependências externas.
struct Rng(u64);

impl Rng {
    const fn new(seed: u64) -> Self {
        Self(seed.wrapping_add(0x9E37_79B9_7F4A_7C15))
    }

    const fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    const fn range(&mut self, max_exclusive: u64) -> u64 {
        self.next_u64() % max_exclusive
    }

    fn uuid(&mut self) -> String {
        let hi = self.next_u64();
        let lo = self.next_u64();
        format!(
            "{:08x}-{:04x}-4{:03x}-a{:03x}-{:012x}",
            (hi >> 32) as u32,
            ((hi >> 16) & 0xFFFF) as u16,
            (hi & 0x0FFF) as u16,
            ((lo >> 48) & 0x0FFF) as u16,
            lo & 0xFFFF_FFFF_FFFF
        )
    }

    fn ipv4(&mut self) -> String {
        let c = self.range(254) + 1;
        let d = self.range(254) + 1;
        format!("10.0.{c}.{d}")
    }
}

/// Gera `count` linhas NDJSON sintéticas realistas de forma determinística a partir de `seed`.
pub fn write_synthetic_logs<W: Write>(
    writer: &mut W,
    count: usize,
    seed: u64,
) -> Result<(), GeneratorError> {
    let mut rng = Rng::new(seed);

    for idx in 0..count {
        let offset_ms = i64::try_from(idx).unwrap_or(i64::MAX).saturating_mul(50);
        let ts = BASE_TIMESTAMP_MS.saturating_add(offset_ms);
        let record = build_synthetic_record(&mut rng, ts);
        serde_json::to_writer(&mut *writer, &record)?;
        writer.write_all(b"\n")?;
    }

    Ok(())
}

fn build_synthetic_record(rng: &mut Rng, ts: i64) -> SyntheticLog<'static> {
    let bucket = rng.range(100);
    let region = REGIONS[(rng.range(REGIONS.len() as u64)) as usize];
    let pod_suffix = rng.range(900) + 100;
    let node_id = rng.range(24) + 1;

    match bucket {
        0..=37 => {
            let latency = rng.range(9) + 1;
            let ip = rng.ipv4();
            SyntheticLog {
                kubernetes: Some(k8s_blob("ingress-gateway", pod_suffix, node_id)),
                ..base_log(
                    ts,
                    "ingress-gateway",
                    "INFO",
                    format!("GET /healthz status=200 latency={latency}ms client={ip}"),
                    region,
                )
            }
        }
        38..=67 => {
            let order_id = rng.uuid();
            let user_id = rng.range(900_000) + 100_000;
            let latency = rng.range(320) + 18;
            let method = METHODS[(rng.range(METHODS.len() as u64)) as usize];
            SyntheticLog {
                kubernetes: Some(k8s_blob("checkout-api", pod_suffix, node_id)),
                request_id: Some(rng.uuid()),
                ..base_log(
                    ts,
                    "checkout-api",
                    "INFO",
                    format!(
                        "Order {order_id} processed user_id={user_id} in {latency}ms via {method}"
                    ),
                    region,
                )
            }
        }
        68..=85 => build_cache_debug_log(rng, ts, region),
        86..=93 => {
            let tenant = TENANTS[(rng.range(TENANTS.len() as u64)) as usize];
            let items = rng.range(400) + 10;
            let duration = rng.range(950) + 50;
            SyntheticLog {
                request_id: Some(rng.uuid()),
                ..base_log(
                    ts,
                    "payments-worker",
                    "INFO",
                    format!(
                        "Settlement batch approved for tenant {tenant} items={items} duration={duration}ms"
                    ),
                    region,
                )
            }
        }
        94..=97 => {
            let duration = rng.range(2400) + 600;
            SyntheticLog {
                request_id: Some(rng.uuid()),
                ..base_log(
                    ts,
                    "checkout-api",
                    "WARN",
                    format!("Slow query detected table=orders duration={duration}ms"),
                    region,
                )
            }
        }
        _ => {
            let tx_id = rng.uuid();
            let attempt = rng.range(4) + 1;
            SyntheticLog {
                request_id: Some(rng.uuid()),
                ..base_log(
                    ts,
                    "payments-worker",
                    "ERROR",
                    format!(
                        "Upstream timeout calling pix-psp tx={tx_id} attempt={attempt} status=504"
                    ),
                    region,
                )
            }
        }
    }
}

fn base_log(
    timestamp: i64,
    service: &'static str,
    level: &'static str,
    message: String,
    region: &'static str,
) -> SyntheticLog<'static> {
    SyntheticLog {
        timestamp,
        service,
        level,
        message,
        region,
        kubernetes: None,
        debug_headers: None,
        request_id: None,
    }
}

fn build_cache_debug_log(rng: &mut Rng, ts: i64, region: &'static str) -> SyntheticLog<'static> {
    let cache_hash = rng.next_u64();
    let ttl = rng.range(3600) + 60;
    let ip = rng.ipv4();
    let trace = format!(
        "Root=1-{:08x}-{:016x}",
        rng.next_u64() as u32,
        rng.next_u64()
    );
    SyntheticLog {
        debug_headers: Some(DebugHeaders {
            user_agent: "Mozilla/5.0 (compatible; SiftlogLoadGen/0.1; +https://siftlog.dev)",
            accept_encoding: "gzip, deflate, br, zstd",
            x_forwarded_for: format!("{ip}, 172.16.0.10"),
            x_amzn_trace_id: trace,
        }),
        ..base_log(
            ts,
            "catalog-service",
            "DEBUG",
            format!("Cache hit key={cache_hash:016x} ttl={ttl}s region={region}"),
            region,
        )
    }
}

fn k8s_blob(service: &str, pod_suffix: u64, node_id: u64) -> K8sMetadata<'static> {
    K8sMetadata {
        cluster: "prod-eks-sa-east-1",
        namespace: "payments-core",
        pod_name: format!("{service}-7d9f8c4b-{pod_suffix}"),
        node_name: format!("ip-10-0-14-{node_id}.sa-east-1.compute.internal"),
        container_image: "123456789012.dkr.ecr.sa-east-1.amazonaws.com/platform/service:v2.41.0-sha256",
        annotations: K8sAnnotations {
            prometheus_scrape: "true",
            istio_sidecar_status: "injected-v1.24.0-envoy-proxy",
            deployment_revision: "48",
            team_owner: "squad-core-platform",
        },
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use siftlog_core::analyzer::{AnalyzerConfig, FinOpsAnalyzer};
    use siftlog_core::pricing::{PricingProfile, Vendor};

    use super::*;
    use crate::ndjson::{DEFAULT_MAX_LINE_BYTES, ingest_ndjson_reader};

    #[test]
    fn generates_deterministic_valid_ndjson_with_realistic_reduction_potential() {
        let mut buf_a = Vec::new();
        let mut buf_b = Vec::new();

        write_synthetic_logs(&mut buf_a, 500, 42).unwrap();
        write_synthetic_logs(&mut buf_b, 500, 42).unwrap();

        assert_eq!(buf_a, buf_b, "mesma seed deve gerar saída idêntica");

        let mut analyzer = FinOpsAnalyzer::new(AnalyzerConfig::default()).unwrap();
        ingest_ndjson_reader(
            Cursor::new(buf_a.as_slice()),
            &mut analyzer,
            DEFAULT_MAX_LINE_BYTES,
        )
        .unwrap();

        let report = analyzer.build_report(&PricingProfile::for_vendor(Vendor::Datadog), 10);
        assert_eq!(report.total_events, 500);
        assert_eq!(report.malformed_lines, 0);
        assert!(report.unique_templates >= 5 && report.unique_templates <= 15);
        assert!(report.byte_reduction_pct > 50.0);
        assert!(report.top_attributes.iter().any(|a| a.key == "kubernetes"));
    }
}
