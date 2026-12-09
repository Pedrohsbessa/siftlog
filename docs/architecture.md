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

## Escopo do Milestone 2 — Motor de Redução Temporal + *Spike Circuit Breaker* (`filter`)

### 1. Portas / Inversão de Dependência (`siftlog-core::ports`)

- `Clock`: abstrai o tempo em milissegundos (`now_ms(&self) -> i64`). Permite testes 100% determinísticos via `FakeClock` (zero `sleep`) e operação em tempo real via `SystemClock`.
- `AlertNotifier`: recebe `SpikeAlert` quando o circuit breaker dispara por anomalia de taxa ou estouro de teto.
- `RecordSink`: recebe `ReducedRecord` (`PassThrough` ou `AggregatedSummary`).

### 2. *Spike Circuit Breaker* (`siftlog-core::spike`)

Protege a fatura contra deploys com `LOG_LEVEL=DEBUG` ou loops infinitos de erro:

- Monitora contagem por chave `(service, TemplateId)` em janelas fixas (`bucket_ms`, padrão `10_000` ms).
- Mantém baseline adaptativo via **EWMA** (*Exponentially Weighted Moving Average*, `alpha` padrão `0.3`) após `warmup_buckets` janelas.
- **Disparo (`Tripped`)** ocorre quando `count_in_bucket > hard_cap_per_bucket` **ou** (após warmup) `count_in_bucket >= min_spike_count && count_in_bucket > ewma * spike_multiplier`.
- **Amostragem logarítmica:** durante um spike, apenas ocorrências cujo excesso seja potência de 2 (`1, 2, 4, 8, 16, 32...`) passam — mantendo visibilidade do incidente sem explodir a fatura.
- **Anti-Alert-Storm:** emite no máximo 1 `SpikeAlert` por chave a cada janela em que o breaker dispara.
- **Anti-OOM:** tabela limitada por `max_tracked_keys` (padrão `10_000`).

### 3. Motor de Redução Ativa (`siftlog-core::reducer`)

Decide o destino de cada `LogEvent` em streaming:

1. **Circuit Breaker primeiro:** se o `SpikeGuard` estiver disparado para `(service, template_id)`:
   - Emite `PassThrough` apenas nas potências de 2 (amostragem logarítmica); demais eventos são contabilizados como `DroppedBySpike`.
2. **Alto sinal (`WARN`/`ERROR`/`FATAL`) e Novidades (`is_new == true`):**
   - Passam imediatamente (`PassThrough`).
3. **Ruído repetitivo (`TRACE`/`DEBUG`/`INFO`):**
   - Acumulados em janelas temporais (`window_ms`, padrão `60_000` ms), limitadas por `max_active_windows` (anti-OOM).
   - Ao expirar a janela (ou em `flush()`), emite **1 `AggregatedSummary`** com `template`, `count`, `total_bytes`, `first_seen_ms`, `last_seen_ms` e `sample_message`.

### 4. Subcomando `siftlog filter` (`siftlog-cli` + `siftlog-adapters`)

- `siftlog filter [FILE] [--output FILE] [--window-secs 60] [--spike-cap 500] [--spike-multiplier 8.0] [--drop-attr KEY]...`
- Processa NDJSON em streaming (usando timestamp do próprio evento em modo offline), remove atributos obesos configurados em `--drop-attr`, emite logs originais + resumos agregados em NDJSON (`stdout`/`--output`) e imprime telemetria FinOps + alertas de spike em `stderr`.

---

## Escopo do Milestone 3 — Proxy HTTP Assíncrono (`siftlog proxy`)

### Arquitetura Concorrente (Actor Pattern sem `Mutex`)

`siftlog-core` permanece **100% síncrono e sem dependências de I/O**. Toda a camada assíncrona vive em `siftlog-adapters::proxy`:

```mermaid
flowchart LR
    CLIENT["Clientes HTTP (NDJSON / JSON Array / Datadog)"] --> AXUM["Axum Server (/v1/logs, /api/v2/logs, /metrics, /healthz)"]
    AXUM -->|"bounded mpsc (try_send -> 429)"| ACTOR["Reducer Actor (tokio::select! + flush timer)"]
    ACTOR -->|"bounded mpsc"| FWD["Forwarder Task (micro-batch HTTP reqwest)"]
    ACTOR -->|"bounded mpsc"| ALERT["Alert Task (Webhook / stderr)"]
    ACTOR -.->|"AtomicU64 lock-free"| METRICS["ProxyMetrics (/metrics Prometheus)"]
```

### Contratos HTTP

- `POST /v1/logs` e `POST /api/v2/logs` (drop-in compatível com Datadog Logs Intake):
  - Aceita NDJSON (1 JSON por linha), JSON Array (`[{...}, {...}]`) ou objeto JSON único (`{...}`).
  - Limite rígido de corpo via `DefaultBodyLimit` (padrão `4 MiB` -> `413 Payload Too Large`).
  - Se a fila limitada de ingestão estiver cheia -> `429 Too Many Requests` + `Retry-After: 1` (*backpressure* explícito anti-OOM).
  - Sucesso -> `202 Accepted` com JSON `{ "accepted_events": N, "malformed_lines": M }`.
- `GET /healthz`: `200 OK` com status do proxy e profundidade da fila.
- `GET /metrics`: `200 OK` (`text/plain; version=0.0.4`) em formato Prometheus expondo eventos, bytes, economia estimada em USD, spikes, rejeições por backpressure e erros de upstream.

### Graceful Shutdown

Ao receber `Ctrl+C` / `SIGTERM` (ou `CancellationToken` em testes):
1. Para de aceitar novas conexões HTTP.
2. Drena todos os lotes já enfileirados no `Reducer Actor`.
3. Executa `reducer.flush_all()` para emitir os resumos pendentes.
4. Aguarda o `Forwarder` enviar o último micro-batch ao upstream antes de encerrar.

---

## Escopo do Milestone 4 — *Flight Recorder* Lossless (`archive`) + `siftlog replay`

### Arquitetura Dual-Path (Hot Path Reduzido + Cold Path 100% Lossless)

Enquanto o *hot path* reduz ~90–95% do volume enviado ao backend caro (Datadog/CloudWatch), o **Flight Recorder** preserva **100% dos logs brutos originais** em disco com compressão Gzip (~85–92% de compressão) e escrita atômica:

```text
archive_dir/
├── manifest.jsonl                   # Índice com zone-maps (min/max ts, services, max_severity)
├── seg-000001-1765230000000.jsonl.gz
└── seg-000002-1765231200000.jsonl.gz
```

### Garantias de Engenharia e Segurança

1. **Escrita Atômica:** cada segmento é gravado em `<nome>.tmp`, finalizado (`GzEncoder::finish` + `sync_all`) e promovido via `rename` antes de ser registrado no `manifest.jsonl` — zero segmento corrompido em crash ou `Ctrl+C`.
2. ***Zone-Map / Segment Pruning*:** `siftlog replay` lê o `manifest.jsonl` primeiro e ignora segmentos inteiros cujo `[min_ts, max_ts]`, conjunto de `services` ou `max_severity` não possa casar com a consulta — sem descomprimir um único byte desses arquivos.
3. **Proteção contra Path Traversal:** o leitor de manifesto rejeita qualquer `file_name` contendo `/`, `\` ou `..`.
4. **Não-Bloqueio do Tokio:** no `siftlog proxy`, o arquivamento roda via canal dedicado (*cold path*) usando `tokio::task::spawn_blocking` para não travar worker threads assíncronas com compressão/disco.

### Subcomando `siftlog replay`

- `siftlog replay <ARCHIVE_DIR> [--service SVC] [--min-severity WARN] [--from-ms TS] [--to-ms TS] [--contains TEXT] [--limit N] [--output FILE | --to-url URL]`
- Consulta local (`stdout`/`--output`) ou reidratação direta de um incidente para um endpoint HTTP (`--to-url`).
