# siftlog

> 🇧🇷 **Português** | 🇺🇸 [English](README.md)

**siftlog** é um motor de **FinOps para Observabilidade** e proxy sidecar HTTP/OTLP assíncrono escrito em **Rust** (`unsafe_code = "forbid"`).

Ele atua entre suas aplicações e provedores de observabilidade (Datadog, CloudWatch, New Relic, Grafana Cloud) para reduzir faturas de logs e traces em **85–95%** sem perder visibilidade operacional — mantendo um **arquivo comprimido 100% lossless** para reidratação sob demanda em incidentes.

---

## O que ele faz

- **Raio-X FinOps (`siftlog analyze`)**: Processa streams NDJSON, agrupa templates repetitivos com **Drain** de memória limitada, aponta atributos JSON obesos e estima economia por provedor.
- **Redução Ativa (`siftlog filter` / `siftlog proxy`)**: Agrega ruído repetitivo (`INFO`/`DEBUG`) em resumos por janela temporal, remove atributos pesados e contém tempestades de erros com **Spike Circuit Breaker adaptativo (EWMA)** + amostragem logarítmica.
- **OpenTelemetry OTLP Nativo (`/v1/logs` e `/v1/traces`)**: Aceita NDJSON, Datadog JSON Array, OTLP/HTTP JSON e **OTLP Protobuf binário** (`application/x-protobuf` + `gzip` com proteção anti-Zip-Bomb), além de **Tail-Based Sampling** para traces (retém 100% de erros, traces lentos e rotas novas; amostra deterministicamente traces saudáveis e rápidos).
- **Políticas por Serviço e Hot-Reload sem Restart**: Regras declarativas em [`siftlog.toml`](siftlog.example.toml) (`aggregate` / `passthrough` / `drop`, janelas, `spike_cap` e corte de atributos por serviço) recarregáveis ao vivo via `POST /admin/reload` ou `SIGHUP`.
- **Flight Recorder Lossless & Upload S3 (`siftlog replay`)**: Arquiva 100% dos eventos brutos em segmentos `.jsonl.gz` atômicos com *zone-map pruning*, retenção automática de disco e uploader S3-compatible em Rust puro (**AWS SigV4** via `ring` — AWS S3, MinIO, Cloudflare R2).
- **Pronto para Produção**: Métricas Prometheus (`/metrics`), probes K8s (`/livez` e `/readyz`), imagem Docker hardened non-root (`~24 MiB` RAM sob pico), manifests Kubernetes Kustomize (`deploy/k8s/`) e CI/CD em GitHub Actions.

---

## Uso Rápido

```bash
# Compilar binário em release
cargo build --release

# 1. Gerar 100 mil logs realistas e rodar o Raio-X FinOps
./target/release/siftlog gen --count 100000 --seed 42 \
  | ./target/release/siftlog analyze --vendor datadog --monthly-scale 720

# 2. Subir o proxy HTTP/OTLP assíncrono
SIFTLOG_API_KEY="local-secret" ./target/release/siftlog proxy \
  --listen 127.0.0.1:8080 \
  --config ./siftlog.example.toml \
  --archive-dir ./archive \
  --archive-max-mb 512

# 3. Recuperar logs brutos de um incidente com segment pruning
./target/release/siftlog replay ./archive --min-severity error --limit 20
```

---

## Arquitetura & Performance

Workspace Cargo hexagonal (`crates/core` domínio puro sem I/O, `crates/adapters`, `crates/cli`) — veja [docs/architecture.md](docs/architecture.md).

Medições em 1 core (`cargo bench -p siftlog-adapters --bench engine_bench`):

| Hot Path | Throughput | p50 | p99 |
| --- | ---: | ---: | ---: |
| `LogReducer` (Drain + EWMA + PolicySet) | **1,83M ev/s** (733 MB/s) | 500 ns | 709 ns |
| `TraceSampler` (Tail-Based Sampling) | **7,55M span/s** (1,58 GB/s) | 84 ns | 208 ns |
| Decode OTLP Protobuf (Logs / Traces) | **1,36M–1,63M reg/s** | 60–72 µs/100 | 78–93 µs/100 |

---

## Verificação

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                 # 91 testes unitários e de integração
kubectl kustomize deploy/k8s           # Manifests K8s (Pod Security restricted)
./e2e/run-e2e.sh                       # Laboratório Docker E2E de 26 cenários (MinIO, OTLP, Caos, SIGHUP)
```

## Licença

Distribuído sob a licença [Apache 2.0](LICENSE).
