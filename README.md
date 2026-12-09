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

# Subir o proxy HTTP assíncrono (com API Key opcional + Flight Recorder + /metrics Prometheus)
SIFTLOG_API_KEY="minha-chave" ./target/release/siftlog proxy \
  --listen 127.0.0.1:8080 \
  --window-secs 60 \
  --drop-attr kubernetes \
  --archive-dir ./archive
curl -s http://127.0.0.1:8080/metrics
```

## Verificação (Guardrails)

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Laboratório E2E completo em Docker (18 cenários: segurança, 50k logs, caos, 429, SIGTERM e replay HTTP)
./e2e/run-e2e.sh
```
