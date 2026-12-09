# siftlog

> 🇺🇸 **English** | 🇧🇷 [Português](README.pt-BR.md)

**siftlog** is a high-throughput **Observability FinOps engine and async HTTP/OTLP sidecar proxy** written in **Rust** (`unsafe_code = "forbid"`).

It sits between your applications and expensive observability backends (Datadog, CloudWatch, New Relic, Grafana Cloud) to cut log and trace bills by **85–95%** without losing operational visibility — while keeping a **100% lossless compressed archive** for on-demand incident replay.

---

## What It Does

- **FinOps X-Ray (`siftlog analyze`)**: Streams NDJSON logs, clusters templates with a memory-bounded **Drain** engine, spots bloated JSON fields, and estimates vendor cost savings.
- **Active Reduction (`siftlog filter` / `siftlog proxy`)**: Aggregates repetitive `INFO`/`DEBUG` noise into compact time-window summaries, strips bloated attributes, and protects against error floods with an adaptive **EWMA Spike Circuit Breaker** + logarithmic sampling.
- **Native OpenTelemetry OTLP (`/v1/logs` & `/v1/traces`)**: Ingests NDJSON, Datadog JSON arrays, OTLP/HTTP JSON, and binary **OTLP Protobuf** (`application/x-protobuf` + `gzip` with anti-Zip-Bomb protection), plus **Tail-Based Sampling** for traces (keeps 100% of error, slow, and novel traces; deterministically samples healthy fast ones).
- **Per-Service Policies & Zero-Restart Hot-Reload**: Declarative [`siftlog.toml`](siftlog.example.toml) rules (`aggregate` / `passthrough` / `drop`, custom windows, spike caps, per-service attribute stripping) reloaded live via `POST /admin/reload` or `SIGHUP`.
- **Lossless Flight Recorder & S3 Cold Tier (`siftlog replay`)**: Archives 100% of raw events in atomic `.jsonl.gz` segments with zone-map pruning, automatic disk retention, and a pure-Rust **AWS SigV4** uploader (AWS S3, MinIO, Cloudflare R2).
- **Production-Ready**: Prometheus `/metrics`, K8s `/livez` & `/readyz`, hardened non-root Docker image (`~24 MiB` RAM under burst), Kubernetes Kustomize bundle (`deploy/k8s/`), and GitHub Actions CI/CD.

---

## Quick Start

```bash
# Build release binary
cargo build --release

# 1. Generate 100k realistic logs and run a FinOps X-Ray
./target/release/siftlog gen --count 100000 --seed 42 \
  | ./target/release/siftlog analyze --vendor datadog --monthly-scale 720

# 2. Run the async HTTP/OTLP sidecar proxy
SIFTLOG_API_KEY="local-secret" ./target/release/siftlog proxy \
  --listen 127.0.0.1:8080 \
  --config ./siftlog.example.toml \
  --archive-dir ./archive \
  --archive-max-mb 512

# 3. Replay raw events from an incident with zone-map segment pruning
./target/release/siftlog replay ./archive --min-severity error --limit 20
```

---

## Architecture & Performance

Hexagonal Cargo workspace (`crates/core` pure domain with zero I/O, `crates/adapters`, `crates/cli`) — see [docs/architecture.md](docs/architecture.md).

Measured single-core (`cargo bench -p siftlog-adapters --bench engine_bench`):

| Hot Path | Throughput | p50 | p99 |
| --- | ---: | ---: | ---: |
| `LogReducer` (Drain + EWMA + PolicySet) | **1.83M ev/s** (733 MB/s) | 500 ns | 709 ns |
| `TraceSampler` (Tail-Based Sampling) | **7.55M span/s** (1.58 GB/s) | 84 ns | 208 ns |
| OTLP Protobuf Decode (Logs / Traces) | **1.36M–1.63M rec/s** | 60–72 µs/100 | 78–93 µs/100 |

---

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                 # 91 unit & in-memory proxy E2E tests
kubectl kustomize deploy/k8s           # Production K8s manifests (Pod Security restricted)
./e2e/run-e2e.sh                       # 26-scenario hardened Docker E2E lab (MinIO, OTLP, Chaos, SIGHUP)
```

## License

Licensed under the [Apache License 2.0](LICENSE).
