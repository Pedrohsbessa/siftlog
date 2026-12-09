# siftlog

Motor de **FinOps para Observabilidade** escrito em **Rust** — analisa fluxos de logs em alta vazão, descobre padrões repetitivos com o algoritmo **Drain**, identifica atributos JSON "obesos" e projeta economia de custos em provedores como Datadog, AWS CloudWatch, New Relic e Grafana Cloud.

## Arquitetura (Hexagonal / Cargo Workspace)

```text
crates/
├── core/       # Domínio puro (ZERO I/O, ZERO async, memória estritamente limitada)
├── adapters/   # Adaptadores NDJSON (anti-OOM) e gerador determinístico
└── cli/        # Binário único (`siftlog gen`, `siftlog analyze`)
```

Consulte [docs/architecture.md](docs/architecture.md) e [AGENTS.md](AGENTS.md) para os contratos, invariantes e roadmap dos próximos milestones.

## Uso Rápido

```bash
# Compilar em release
cargo build --release

# Gerar 100.000 logs realistas e rodar Raio-X FinOps em streaming
./target/release/siftlog gen --count 100000 --seed 42 \
  | ./target/release/siftlog analyze --vendor datadog --monthly-scale 720

# Analisar um arquivo NDJSON existente com saída JSON
./target/release/siftlog analyze prod-sample.jsonl --vendor cloudwatch --format json

# Filtrar um stream NDJSON com agregação temporal, Spike Circuit Breaker e Flight Recorder lossless
./target/release/siftlog filter prod-sample.jsonl \
  --window-secs 60 \
  --drop-attr kubernetes \
  --archive-dir ./archive \
  --output filtered.jsonl

# Consultar ou reidratar logs brutos de um incidente com segment pruning
./target/release/siftlog replay ./archive --service saker-grpc --min-severity error --limit 20

# Subir o proxy HTTP assíncrono (API Key, upstream gzip+auth, retenção local + S3/MinIO e /metrics)
SIFTLOG_API_KEY="minha-chave" \
SIFTLOG_UPSTREAM_API_KEY="dd-key" \
SIFTLOG_S3_ACCESS_KEY="minioadmin" \
SIFTLOG_S3_SECRET_KEY="miniopass" \
./target/release/siftlog proxy \
  --listen 127.0.0.1:8080 \
  --upstream https://http-intake.logs.datadoghq.com/api/v2/logs \
  --upstream-gzip \
  --trace-upstream http://127.0.0.1:4318/v1/traces \
  --trace-wait-secs 5 \
  --trace-slow-ms 500 \
  --trace-sample-rate 0.05 \
  --window-secs 60 \
  --config ./siftlog.example.toml \
  --drop-attr kubernetes \
  --archive-dir ./archive \
  --archive-max-mb 512 \
  --archive-max-segments 20 \
  --archive-ttl-secs 86400 \
  --archive-s3-endpoint http://127.0.0.1:9000 \
  --archive-s3-bucket siftlog-archive \
  --archive-s3-prefix prod

# Hot-reload de siftlog.toml sem restart (HTTP protegido ou SIGHUP)
curl -X POST -H "Authorization: Bearer minha-chave" http://127.0.0.1:8080/admin/reload
curl -s http://127.0.0.1:8080/metrics
```

## Verificação (Guardrails)

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Benchmarks em --release (throughput + p50/p95/p99/p99.9 dos 5 hot paths)
cargo bench -p siftlog-adapters --bench engine_bench

# Validação dos manifests Kubernetes (Kustomize + Pod Security Restricted)
kubectl kustomize deploy/k8s

# Laboratório E2E completo em Docker (26 cenários: segurança, gzip/zip-bomb, políticas TOML + hot-reload, OTLP Protobuf/JSON + Tail-Based Sampling, 50k logs, caos, 429, retenção, SIGTERM, replay e S3/MinIO)
./e2e/run-e2e.sh
```
