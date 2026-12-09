# siftlog — Especificação de Arquitetura (v0.1 / Milestone 1)

## Visão Geral

O **siftlog** é um motor em Rust de **FinOps para Observabilidade**: ele analisa fluxos de logs em alta vazão, descobre padrões repetitivos usando mineração de templates (**Drain**), identifica atributos JSON "obesos", projeta custos por provedor de observabilidade e (nos próximos milestones) atua como proxy de redução com *Spike Circuit Breaker* e *Flight Recorder* lossless em Parquet.

## Diagrama de Dependências (Hexagonal)

```mermaid
flowchart LR
    CLI["siftlog-cli (clap + report)"] --> ADAPTERS["siftlog-adapters (NDJSON, Gen, HTTP, Parquet)"]
    CLI --> CORE["siftlog-core (Domínio Puro)"]
    ADAPTERS --> CORE
```

- `siftlog-core` **não depende** de nenhum adaptador ou runtime assíncrono.
- Fronteiras de I/O entram apenas em `siftlog-adapters` e são conectadas no `siftlog-cli`.

---

## Escopo do Milestone 1 — Raio-X FinOps (`analyze` + `gen`)

### 1. Modelo de Domínio (`siftlog-core::model`)

- `Severity`: `Trace | Debug | Info | Warn | Error | Fatal` (ordenável, `is_high_signal()` retorna `true` para `Warn`, `Error`, `Fatal`).
- `AttributeSize`: `(key: String, byte_len: usize)` — tamanho em bytes serializados de cada atributo de topo do evento.
- `LogEvent`:
  - `timestamp_ms: Option<i64>`
  - `service: String`
  - `severity: Severity`
  - `message: String`
  - `raw_bytes: usize` (tamanho real da linha em bytes UTF-8)
  - `attributes: Vec<AttributeSize>` (peso dos campos extras do log)

### 2. Tokenizer Semântico (`siftlog-core::tokenizer`)

Divide a mensagem de log em tokens normalizados preservando a estrutura estática e substituindo partes variáveis:

| Padrão | Substituição | Exemplo |
| --- | --- | --- |
| UUID v4/genérico | `<UUID>` | `550e8400-e29b-41d4-a716-446655440000` -> `<UUID>` |
| Timestamp ISO-8601 | `<TS>` | `2026-12-08T21:50:00Z` -> `<TS>` |
| Endereço IPv4 (com porta opcional) | `<IP>` | `10.0.4.21:8080` -> `<IP>` |
| E-mail | `<EMAIL>` | `ana@empresa.com` -> `<EMAIL>` |
| Hex longo (`0x...` ou >= 8 hex com dígitos) | `<HEX>` | `0xdeadbeef`, `a3f901c2b8` -> `<HEX>` |
| Número / duração / tamanho | `<NUM>` | `42`, `3.14`, `125ms`, `512KB` -> `<NUM>` |
| Par `chave=valor` | `chave=<MASK>` | `user_id=98123` -> `user_id=<NUM>` |

### 3. Motor Drain (`siftlog-core::drain`)

Implementação determinística e com **memória limitada** do algoritmo *Drain* (Prefix Tree):

- **Configuração (`DrainConfig`)**:
  - `depth: usize` (padrão `4`, mínimo `3`) — profundidade da árvore (raiz + comprimento + prefixos + folhas).
  - `sim_threshold: f64` (padrão `0.5`, intervalo `(0.0, 1.0]`) — fração mínima de tokens idênticos para agrupar no mesmo template.
  - `max_children: usize` (padrão `100`) — limite de filhos por nó interno antes de rotear para wildcard `<*>`.
  - `max_clusters: usize` (padrão `10_000`) — teto rígido de templates distintos (**invariante anti-OOM**).
- **Comportamento de Overflow**: ao atingir `max_clusters`, novos padrões inéditos são agrupados no cluster reservado `TemplateId(0)` (`<OVERFLOW>`) com contador próprio, sem crescer memória infinitamente.

### 4. Precificação FinOps (`siftlog-core::pricing`)

Modelos transparentes de custo mensal baseado em **GB ingeridos** e **milhões de eventos indexados**:

- `Datadog`: \$0.10/GB ingerido + \$1.70 / 1M eventos indexados (estimativa padrão 15d).
- `CloudWatch`: \$0.50/GB ingerido + \$0.00 / 1M eventos (cobrança pura por volume).
- `NewRelic`: \$0.35/GB ingerido + \$0.00 / 1M eventos.
- `GrafanaCloud`: \$0.50/GB ingerido + \$0.00 / 1M eventos.
- `Custom { per_gb_usd, per_million_events_usd }`.

### 5. Analisador FinOps (`siftlog-core::analyzer`)

Processa eventos em streaming (`ingest(&mut self, event: &LogEvent)`) mantendo consumo de memória constante e gera `FinOpsReport`:

- Totais: eventos válidos, linhas malformadas, total de bytes, templates únicos, eventos em overflow.
- Distribuição por `Severity` e por `Service`.
- **Top Templates Vilões** (ordenados por bytes consumidos), com sugestão automática de ação:
  - `Keep`: `Warn`/`Error`/`Fatal` ou templates raros (`count < min_repetitions`).
  - `Aggregate`: `Trace`/`Debug`/`Info` repetitivos (`count >= min_repetitions`), estimando redução para `max(1, count / aggregation_ratio)` eventos resumo.
- **Top Atributos Obesos**: chaves JSON extras ordenadas por bytes acumulados e % do volume total.
- **Estimativa Financeira**: custo atual da amostra (e projeção mensal com fator configurável), custo pós-redução estimada e economia em USD e %.

### 6. CLI (`siftlog-cli`)

- `siftlog gen [--count 20000] [--seed 42] [--output FILE]`
  - Gera stream NDJSON determinístico simulando microserviços reais (`checkout-api`, `auth-service`, `k8s-ingress`, `payments-worker`), incluindo healthchecks, logs `INFO` com UUID/latência, metadados gigantes de Kubernetes e um burst de erros.
- `siftlog analyze [FILE] [--vendor datadog|cloudwatch|newrelic|grafana-cloud|custom] [--price-per-gb F] [--price-per-million F] [--top 10] [--monthly-scale 1.0] [--format table|json]`
  - Lê de `FILE` ou `stdin` linha a linha (limite `max_line_bytes = 1 MiB`), executa o analisador e exibe o Raio-X FinOps.

---

## Roadmap Próximos Milestones

- **Milestone 2:** Motor de redução temporal (windowed aggregation), preservação de novidades e *Spike Circuit Breaker* (EWMA + amostragem logarítmica) com `FakeClock`.
- **Milestone 3:** Proxy HTTP assíncrono (`axum` + `tokio`), backpressure com canais limitados, `/metrics` Prometheus / TUI `ratatui`.
- **Milestone 4:** *Flight Recorder* lossless em Apache Parquet + Zstd (`arrow-rs`) e comando `siftlog replay`.
