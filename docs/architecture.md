# siftlog — Especificação de Arquitetura (v1.0)

## Visão Geral

O **siftlog** é um motor e sidecar de **FinOps para Observabilidade** escrito em **Rust (Edition 2024, `unsafe_code = "forbid"`)**. Ele reduz radicalmente custos de ingestão/indexação em backends de observabilidade (Datadog, AWS CloudWatch, New Relic, Grafana Cloud) sem perda de fidelidade operacional:

- **Hot Path Reduzido**: descoberta de templates em streaming (**Drain**), agregação temporal de ruído repetitivo, corte de atributos JSON obesos, *Spike Circuit Breaker* adaptativo (EWMA + amostragem logarítmica), políticas declarativas por serviço (`siftlog.toml`) com hot-reload sem restart e *Tail-Based Sampling* inteligente para Traces OTLP.
- **Cold Path 100% Lossless (*Flight Recorder*)**: arquivamento atômico em segmentos `.jsonl.gz` com *zone-maps*, retenção automática de disco, upload assíncrono S3-compatible em Rust puro (AWS Signature V4 via `ring`) e reidratação sob demanda via `siftlog replay`.

---

## Arquitetura Hexagonal & Pipeline Concorrente

`siftlog-core` permanece **100% puro** (zero I/O, zero `tokio`, zero `serde_json`, zero `prost`). Toda a camada assíncrona, HTTP, OTLP, TOML, disco e S3 vive em `siftlog-adapters`, conectada pelo binário único `siftlog-cli`.

```mermaid
flowchart LR
    CLIENTS["Apps / OTel SDKs\n(NDJSON, Datadog, OTLP Protobuf/JSON, Gzip)"] -->|"API Key + BodyLimit\n+ Anti-Zip-Bomb"| AXUM["Axum 0.8 HTTP\n/v1/logs, /api/v2/logs, /v1/traces\n/admin/reload, /metrics, /livez, /readyz"]
    AXUM -->|"bounded mpsc\n(full -> 429)"| ACTOR["Reducer Actor\n(Drain + SpikeGuard + PolicySet)"]
    AXUM -->|"POST /admin/reload\n+ SIGHUP"| CTRL["PolicyReloader\n(spawn_blocking TOML)"]
    CTRL -->|"ControlCommand\n(barreira causal)"| ACTOR
    AXUM -->|"bounded mpsc\n(/v1/traces)"| TACTOR["Trace Actor\n(Tail-Based Sampler)"]
    ACTOR -->|"Hot Path"| LFWD["Log Forwarder\n(Gzip + UpstreamAuth)"]
    ACTOR -->|"Cold Path 100%"| ARCH["Flight Recorder\n(spawn_blocking .jsonl.gz + Retenção)"]
    ARCH -->|"Segmento + Manifest"| S3["S3Uploader\n(AWS SigV4 via ring)"]
    ACTOR -->|"SpikeAlert"| ALERT["Alert Dispatcher\n(Webhook / stderr)"]
    TACTOR -->|"Traces Retidos"| TFWD["Trace Forwarder\n(Gzip + UpstreamAuth)"]
    ACTOR -.->|"AtomicU64 lock-free"| METRICS["ProxyMetrics (/metrics)"]
    TACTOR -.->|"AtomicU64 lock-free"| METRICS
```

---

## Módulos de Domínio (`crates/core`)

1. **`model.rs`**: `Severity` (`Trace..Fatal`), `LogEvent`, `TemplateId` (`TemplateId(0)` reservado para `<OVERFLOW>`).
2. **`tokenizer.rs`**: tokenização *zero-copy* com `Cow<'_, str>`, mascaramento de UUID, IPv4, ISO-8601, e-mail, hex, números/durações/tamanhos, segmentos dinâmicos de rotas HTTP (`/api/items/<UUID>`) e pares `chave=<MASK>`.
3. **`drain.rs`**: árvore de prefixos *Drain* baseada em Arena/Slab com teto rígido `max_clusters` (anti-OOM) e fusão *in-place* preservando chaves `chave=<*>`.
4. **`pricing.rs` & `analyzer.rs`**: perfis tarifários (`Datadog`, `CloudWatch`, `NewRelic`, `GrafanaCloud`, `Custom`) e Raio-X FinOps em streaming (`siftlog analyze`).
5. **`ports.rs`**: traits `Clock` (`ManualClock` determinístico / `SystemClock`), `AlertNotifier` e `AggregatedSummary`.
6. **`spike.rs`**: *Spike Circuit Breaker* por `(service, TemplateId)` com baseline EWMA (protegida contra envenenamento em spikes), *hard cap*, amostragem logarítmica (`is_power_of_two`), `alert_cooldown_ms` anti-*alert storm* e overrides por serviço.
7. **`policy.rs`**: `PolicySet` e `ServicePolicy` com precedência determinística `services[svc] > defaults > CLI`, suportando `LowSignalMode` (`Aggregate`, `PassThrough`, `Drop`), `window_ms`, `spike_hard_cap`, `spike_multiplier`, `high_signal_min` e `drop_attributes` por serviço.
8. **`reducer.rs`**: `LogReducer<C: Clock>` integrando `DrainEngine`, `SpikeGuard`, `PolicySet` e janelas temporais com sweep amortizado e `apply_policies` atômico.
9. **`trace.rs`**: `TraceSampler<C: Clock, T>` (*Tail-Based Sampling* anti-OOM) com decisão *all-or-nothing* por `trace_id`: retém 100% dos traces com erro (`Error`), lentos (`>= slow_threshold_ms`) ou operações inéditas (`NovelOperation`), e aplica amostragem determinística via hash FNV-1a do `trace_id` para traces saudáveis e rápidos.

---

## Adaptadores, Segurança & Produção (`crates/adapters` + `crates/cli`)

### 1. Ingestão HTTP, OTLP Nativo & Defesa Anti-DoS
- **`POST /v1/logs`**: aceita NDJSON, Datadog JSON Array, OTLP/HTTP JSON (`{"resourceLogs": [...]}`) e OTLP/HTTP Protobuf (`Content-Type: application/x-protobuf` via `prost` sem `protoc`).
- **`POST /v1/traces`**: aceita OTLP/HTTP Protobuf e OTLP/HTTP JSON (`{"resourceSpans": [...]}`), alimentando o `TraceActor` lock-free.
- **`Content-Encoding: gzip`**: descompressão limitada com `Read::take(max_decompressed + 1)` bloqueando *Zip-Bombs* (`413`), gzip corrompido (`400`) e encodings desconhecidos (`415`).
- **Autenticação *Fail-Closed***: middleware `ApiKey` com comparação *constant-time* (`Authorization: Bearer` ou `DD-API-KEY`) protegendo `/v1/logs`, `/api/v2/logs`, `/v1/traces` e `/admin/reload`, com redação de segredos em `Debug` e logs.
- **Saída ao Upstream**: suporte a `--upstream-gzip` e `UpstreamAuth` (`SIFTLOG_UPSTREAM_API_KEY` + `--upstream-auth-header dd-api-key|bearer|<custom>`).
- **Probes K8s**: `/healthz`, `/livez` (sempre `200 OK`) e `/readyz` (`200 OK` ou `503` sob fila saturada para *backpressure shedding* nativo).

### 2. Hot-Reload Sem Restart (`siftlog.toml`)
- Carregamento via `policy_config.rs` com `#[serde(deny_unknown_fields)]` e limite de leitura de 1 MiB.
- Gatilhos: **`POST /admin/reload`** (protegido por `ApiKey`) e **`SIGHUP`** (padrão POSIX/Kubernetes).
- Leitura/validação fora do Actor (`spawn_blocking`) + barreira causal limitada no `ReducerActor` drenando lotes pendentes de `ingest_rx` antes da troca atômica; arquivos inválidos são rejeitados preservando 100% a política anterior.

### 3. *Flight Recorder*, Retenção e Upload S3-Compatible
- Escrita atômica `.tmp -> sync_data -> rename` em segmentos `.jsonl.gz` + `manifest.jsonl` com *zone-maps* e proteção contra *path traversal*.
- Retenção local (`--archive-max-mb`, `--archive-max-segments`, `--archive-ttl-secs`) reescrevendo `manifest.jsonl` atomicamente antes de remover arquivos antigos, preservando o segmento mais recente e mantendo sequência `seg-XXXXXX` estritamente monotônica.
- `S3Uploader` em Rust puro assinando requisições `PUT` com **AWS Signature V4 (`ring`)**, compatível com AWS S3, `MinIO`, Cloudflare R2 e `SeaweedFS`, subindo primeiro o `.jsonl.gz` e depois o `manifest.jsonl` com drenagem garantida no `SIGTERM`.

---

## Performance Medida (`--release` single-core)

Medições obtidas via `cargo bench -p siftlog-adapters --bench engine_bench`:

| Hot Path | Throughput | Vazão | p50 | p99 | p99.9 |
| --- | ---: | ---: | ---: | ---: | ---: |
| `Tokenizer` (`Cow<'_, str>`) | 1.48M msg/s | 116.8 MB/s | 584 ns | 1.33 µs | 6.21 µs |
| `DrainEngine` (Arena/Slab) | 2.01M msg/s | 159.0 MB/s | 458 ns | 709 ns | 3.58 µs |
| `LogReducer` completo | **1.83M ev/s** | **733.2 MB/s** | **500 ns** | **709 ns** | **2.83 µs** |
| `TraceSampler` (Tail-Based) | **7.55M span/s** | **1,583.1 MB/s** | **84 ns** | **208 ns** | **1.00 µs** |
| OTLP Logs Protobuf (100/lote) | 1.36M logs/s | 140.6 MB/s | 72.2 µs/lote | 92.8 µs/lote | 114.8 µs/lote |
| OTLP Traces Protobuf (100/lote) | 1.63M spans/s | 146.5 MB/s | 60.5 µs/lote | 78.6 µs/lote | 101.5 µs/lote |

Memória residente observada em container hardened (`mem_limit: 64m`) sob carga simultânea de 50.000 logs reais + 30.000 templates únicos + OTLP Traces + upload `MinIO` S3: **17.7–24.2 MiB / 64 MiB**.

---

## Deploy Cloud-Native & CI/CD

- **Kubernetes (`deploy/k8s/`)**: bundle Kustomize validado com `kubectl kustomize deploy/k8s` — Namespace com Pod Security `restricted`, `ServiceAccount` sem automount, `Deployment` UID `10001` `readOnlyRootFilesystem: true`, `startupProbe`/`readinessProbe`/`livenessProbe`, `preStop`, `HPA`, `PDB`, `NetworkPolicy` anti-SSRF (bloqueio IMDS `169.254.169.254/32`), `ConfigMap`, template de `Secret` e `ServiceMonitor`.
- **GitHub Actions (`.github/workflows/`)**:
  - `ci.yml`: *fail-fast* (`fmt`, `clippy -D warnings`, validação Kustomize) -> testes workspace + benchmark smoke + `cargo-audit` (RustSec) -> build Docker com cache GHA + Trivy CVE scan + suíte E2E hardened de **26 cenários** (`./e2e/run-e2e.sh`).
  - `release.yml`: acionado em tags `v*.*.*`, publica imagem multi-arch (`linux/amd64`, `linux/arm64`) no GHCR com SBOM e SLSA Build Provenance via OIDC (zero credenciais estáticas).
