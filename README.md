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

# Filtrar um stream NDJSON com agregação temporal, Spike Circuit Breaker e remoção de atributos
./target/release/siftlog filter prod-sample.jsonl \
  --window-secs 60 \
  --drop-attr kubernetes \
  --output filtered.jsonl

# Subir o proxy HTTP assíncrono (aceita NDJSON em /v1/logs e Datadog JSON Array em /api/v2/logs)
./target/release/siftlog proxy --listen 127.0.0.1:8080 --window-secs 60 --drop-attr kubernetes
# Consultar métricas Prometheus em tempo real:
curl -s http://127.0.0.1:8080/metrics
```

## Verificação (Guardrails)

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
