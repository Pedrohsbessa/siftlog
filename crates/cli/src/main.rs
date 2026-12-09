#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

mod handlers;
mod report;

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Result;
use clap::{Args, Parser, Subcommand, ValueEnum};
use siftlog_core::model::Severity;

#[derive(Debug, Parser)]
#[command(
    name = "siftlog",
    version,
    about = "Motor FinOps de observabilidade em Rust — Raio-X, redução e Flight Recorder de logs"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Gera logs NDJSON sintéticos realistas para testes e benchmarks locais.
    Gen(GenArgs),
    /// Analisa um arquivo ou stdin NDJSON e gera o Raio-X `FinOps`.
    Analyze(AnalyzeArgs),
    /// Filtra um stream NDJSON aplicando agregação temporal, circuit breaker e corte de atributos.
    Filter(FilterArgs),
    /// Sobe o proxy HTTP assíncrono com backpressure (429), agregação e `/metrics` Prometheus.
    Proxy(Box<ProxyArgs>),
    /// Consulta ou reidrata logs brutos do *Flight Recorder* aplicando *segment pruning*.
    Replay(ReplayArgs),
}

#[derive(Debug, Args)]
pub(crate) struct GenArgs {
    /// Quantidade de linhas NDJSON a gerar.
    #[arg(long, default_value_t = 20_000)]
    pub count: usize,
    /// Seed determinística do gerador.
    #[arg(long, default_value_t = 42)]
    pub seed: u64,
    /// Arquivo de saída (se omitido, escreve em stdout).
    #[arg(short, long)]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum VendorArg {
    Datadog,
    Cloudwatch,
    Newrelic,
    GrafanaCloud,
    Custom,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum OutputFormat {
    Table,
    Json,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum UpstreamFormatArg {
    Ndjson,
    JsonArray,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum SeverityArg {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
}

impl From<SeverityArg> for Severity {
    fn from(value: SeverityArg) -> Self {
        match value {
            SeverityArg::Trace => Self::Trace,
            SeverityArg::Debug => Self::Debug,
            SeverityArg::Info => Self::Info,
            SeverityArg::Warn => Self::Warn,
            SeverityArg::Error => Self::Error,
            SeverityArg::Fatal => Self::Fatal,
        }
    }
}

#[derive(Debug, Args)]
pub(crate) struct AnalyzeArgs {
    /// Arquivo NDJSON de entrada (se omitido, lê de stdin).
    pub file: Option<PathBuf>,
    /// Perfil tarifário do provedor de observabilidade.
    #[arg(long, value_enum, default_value_t = VendorArg::Datadog)]
    pub vendor: VendorArg,
    /// Preço por GB ingerido em USD (usado quando --vendor custom).
    #[arg(long, default_value_t = 0.50)]
    pub price_per_gb: f64,
    /// Preço por 1M de eventos indexados em USD (usado quando --vendor custom).
    #[arg(long, default_value_t = 0.0)]
    pub price_per_million: f64,
    /// Quantidade máxima de templates/atributos exibidos nos rankings.
    #[arg(long, default_value_t = 10)]
    pub top: usize,
    /// Fator multiplicador para projetar a amostra para um mês (ex: 720 se amostra = 1h).
    #[arg(long, default_value_t = 1.0)]
    pub monthly_scale: f64,
    /// Mínimo de repetições de um template INFO/DEBUG para sugerir agregação.
    #[arg(long, default_value_t = 5)]
    pub min_repetitions: u64,
    /// Fator médio estimado de compressão na agregação por janela.
    #[arg(long, default_value_t = 50)]
    pub aggregation_ratio: u64,
    /// Limite máximo de clusters Drain em memória (proteção anti-OOM).
    #[arg(long, default_value_t = 10_000)]
    pub max_clusters: usize,
    /// Formato de saída do relatório.
    #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
    pub format: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct ArchiveRetentionArgs {
    /// Diretório do *Flight Recorder* para arquivar 100% dos logs brutos em `.jsonl.gz`.
    #[arg(long)]
    pub archive_dir: Option<PathBuf>,
    /// Máximo de eventos por segmento `.jsonl.gz` antes de rotacionar.
    #[arg(long, default_value_t = 10_000)]
    pub segment_events: u64,
    /// Teto máximo de disco do archive local em MiB (poda segmentos antigos mantendo o mais recente).
    #[arg(long)]
    pub archive_max_mb: Option<u64>,
    /// Quantidade máxima de segmentos `.jsonl.gz` mantidos no archive local.
    #[arg(long)]
    pub archive_max_segments: Option<usize>,
    /// Retenção máxima (TTL) em segundos baseada no timestamp dos logs arquivados.
    #[arg(long)]
    pub archive_ttl_secs: Option<u64>,
}

#[derive(Debug, Args)]
pub(crate) struct S3ArchiveArgs {
    /// Endpoint S3-compatible para upload de segmentos (ex.: `http://minio:9000`).
    #[arg(long = "archive-s3-endpoint")]
    pub endpoint: Option<String>,
    /// Bucket S3 de destino dos segmentos `.jsonl.gz` e `manifest.jsonl`.
    #[arg(long = "archive-s3-bucket")]
    pub bucket: Option<String>,
    /// Prefixo opcional de chave no bucket S3 (ex.: `prod/siftlog`).
    #[arg(long = "archive-s3-prefix", default_value = "")]
    pub prefix: String,
    /// Região AWS usada na assinatura Signature V4.
    #[arg(long = "archive-s3-region", default_value = "us-east-1")]
    pub region: String,
    /// Access Key S3 (ou defina `SIFTLOG_S3_ACCESS_KEY` / `AWS_ACCESS_KEY_ID`).
    #[arg(long = "archive-s3-access-key")]
    pub access_key: Option<String>,
    /// Secret Key S3 (ou defina `SIFTLOG_S3_SECRET_KEY` / `AWS_SECRET_ACCESS_KEY`).
    #[arg(long = "archive-s3-secret-key")]
    pub secret_key: Option<String>,
}

#[derive(Debug, Args)]
pub(crate) struct TraceArgs {
    /// URL HTTP de destino para spans dos traces retidos pelo *Tail-Based Sampler* (`/v1/traces`).
    #[arg(id = "trace_upstream", long = "trace-upstream")]
    pub upstream: Option<String>,
    /// Janela de espera em segundos para acumular spans antes da decisão de *Tail-Based Sampling*.
    #[arg(id = "trace_wait_secs", long = "trace-wait-secs", default_value_t = 5)]
    pub wait_secs: u64,
    /// Duração mínima em ms acima da qual 100% do trace é retido (mesmo sem erro).
    #[arg(id = "trace_slow_ms", long = "trace-slow-ms", default_value_t = 500)]
    pub slow_ms: u64,
    /// Taxa determinística de retenção (0.0 a 1.0) para traces saudáveis e rápidos.
    #[arg(
        id = "trace_sample_rate",
        long = "trace-sample-rate",
        default_value_t = 0.05
    )]
    pub sample_rate: f64,
    /// Limite rígido de traces em buffer simultaneamente (proteção anti-OOM).
    #[arg(
        id = "trace_max_buffered",
        long = "trace-max-buffered",
        default_value_t = 4_096
    )]
    pub max_buffered: usize,
}

#[derive(Debug, Args)]
pub(crate) struct FilterArgs {
    /// Arquivo NDJSON de entrada (se omitido, lê de stdin).
    pub file: Option<PathBuf>,
    /// Arquivo NDJSON de saída (se omitido, escreve em stdout).
    #[arg(short, long)]
    pub output: Option<PathBuf>,
    /// Duração da janela de agregação de logs repetitivos em segundos.
    #[arg(long, default_value_t = 60)]
    pub window_secs: u64,
    /// Duração do bucket do *Spike Circuit Breaker* em segundos.
    #[arg(long, default_value_t = 10)]
    pub spike_bucket_secs: u64,
    /// Teto absoluto de eventos por bucket antes de abrir o circuit breaker.
    #[arg(long, default_value_t = 500)]
    pub spike_cap: u64,
    /// Multiplicador EWMA para detecção adaptativa de spikes.
    #[arg(long, default_value_t = 6.0)]
    pub spike_multiplier: f64,
    /// Intervalo mínimo em segundos entre alertas consecutivos do mesmo `(service, template)`.
    #[arg(long, default_value_t = 300)]
    pub alert_cooldown_secs: u64,
    /// Atributo JSON de topo a remover de eventos pass-through (pode repetir a flag).
    #[arg(long = "drop-attr")]
    pub drop_attrs: Vec<String>,
    /// Arquivo TOML opcional com políticas declarativas por serviço (`siftlog.toml`).
    #[arg(short, long)]
    pub config: Option<PathBuf>,
    #[command(flatten)]
    pub archive: ArchiveRetentionArgs,
    /// Limite máximo de clusters Drain em memória (proteção anti-OOM).
    #[arg(long, default_value_t = 10_000)]
    pub max_clusters: usize,
    /// Suprime o resumo operacional exibido em stderr.
    #[arg(short, long, default_value_t = false)]
    pub quiet: bool,
}

#[derive(Debug, Args)]
pub(crate) struct ProxyArgs {
    /// Endereço e porta de escuta do proxy HTTP.
    #[arg(long, default_value = "127.0.0.1:8080")]
    pub listen: SocketAddr,
    /// URL HTTP de destino para envio dos logs reduzidos (omitir = modo local/dry-run).
    #[arg(long)]
    pub upstream: Option<String>,
    /// Formato dos micro-batches enviados ao upstream.
    #[arg(long, value_enum, default_value_t = UpstreamFormatArg::Ndjson)]
    pub upstream_format: UpstreamFormatArg,
    /// Chave de API enviada ao backend upstream (ou defina `SIFTLOG_UPSTREAM_API_KEY`).
    #[arg(long)]
    pub upstream_api_key: Option<String>,
    /// Cabeçalho usado na autenticação do upstream (`dd-api-key`, `bearer` ou nome de header HTTP).
    #[arg(long, default_value = "dd-api-key")]
    pub upstream_auth_header: String,
    /// Comprime micro-batches enviados ao upstream com `Content-Encoding: gzip`.
    #[arg(long, default_value_t = false)]
    pub upstream_gzip: bool,
    /// URL de webhook (Slack/Discord/HTTP) para alertas do *Spike Circuit Breaker*.
    #[arg(long)]
    pub webhook_url: Option<String>,
    /// Chave de API exigida em `/v1/logs`, `/api/v2/logs` e `/admin/reload` (ou `SIFTLOG_API_KEY`).
    #[arg(long)]
    pub api_key: Option<String>,
    /// Arquivo TOML opcional com políticas declarativas por serviço (hot-reload via `POST /admin/reload` ou `SIGHUP`).
    #[arg(short, long)]
    pub config: Option<PathBuf>,
    #[command(flatten)]
    pub archive: ArchiveRetentionArgs,
    #[command(flatten)]
    pub s3: S3ArchiveArgs,
    #[command(flatten)]
    pub trace: TraceArgs,
    /// Perfil tarifário usado no cálculo da métrica `siftlog_estimated_savings_usd`.
    #[arg(long, value_enum, default_value_t = VendorArg::Datadog)]
    pub vendor: VendorArg,
    /// Preço por GB ingerido em USD (quando `--vendor custom`).
    #[arg(long, default_value_t = 0.50)]
    pub price_per_gb: f64,
    /// Preço por 1M de eventos indexados em USD (quando `--vendor custom`).
    #[arg(long, default_value_t = 0.0)]
    pub price_per_million: f64,
    /// Duração da janela de agregação de logs repetitivos em segundos.
    #[arg(long, default_value_t = 60)]
    pub window_secs: u64,
    /// Duração do bucket do *Spike Circuit Breaker* em segundos.
    #[arg(long, default_value_t = 10)]
    pub spike_bucket_secs: u64,
    /// Teto absoluto de eventos por bucket antes de abrir o circuit breaker.
    #[arg(long, default_value_t = 500)]
    pub spike_cap: u64,
    /// Multiplicador EWMA para detecção adaptativa de spikes.
    #[arg(long, default_value_t = 6.0)]
    pub spike_multiplier: f64,
    /// Intervalo mínimo em segundos entre alertas consecutivos do mesmo `(service, template)`.
    #[arg(long, default_value_t = 300)]
    pub alert_cooldown_secs: u64,
    /// Atributo JSON de topo a remover de eventos pass-through (pode repetir a flag).
    #[arg(long = "drop-attr")]
    pub drop_attrs: Vec<String>,
    /// Capacidade máxima de lotes na fila interna antes de responder HTTP 429.
    #[arg(long, default_value_t = 256)]
    pub queue_capacity: usize,
    /// Tamanho máximo de payload HTTP em KiB (acima disso retorna HTTP 413).
    #[arg(long, default_value_t = 4096)]
    pub max_body_kb: usize,
    /// Limite máximo de clusters Drain em memória (proteção anti-OOM).
    #[arg(long, default_value_t = 10_000)]
    pub max_clusters: usize,
}

#[derive(Debug, Args)]
pub(crate) struct ReplayArgs {
    /// Diretório do *Flight Recorder* contendo `manifest.jsonl` e segmentos `.jsonl.gz`.
    pub archive_dir: PathBuf,
    /// Filtra por nome exato do serviço.
    #[arg(long)]
    pub service: Option<String>,
    /// Severidade mínima dos eventos recuperados.
    #[arg(long, value_enum)]
    pub min_severity: Option<SeverityArg>,
    /// Timestamp mínimo inclusivo em milissegundos (epoch ms).
    #[arg(long)]
    pub from_ms: Option<i64>,
    /// Timestamp máximo inclusivo em milissegundos (epoch ms).
    #[arg(long)]
    pub to_ms: Option<i64>,
    /// Substring case-insensitive procurada na mensagem do log.
    #[arg(long)]
    pub contains: Option<String>,
    /// Limite máximo de eventos recuperados.
    #[arg(long)]
    pub limit: Option<u64>,
    /// Arquivo de saída NDJSON (se omitido e sem `--to-url`, escreve em stdout).
    #[arg(short, long)]
    pub output: Option<PathBuf>,
    /// Reenvia os eventos recuperados em micro-batches HTTP para esta URL.
    #[arg(long)]
    pub to_url: Option<String>,
    /// Formato HTTP usado com `--to-url`.
    #[arg(long, value_enum, default_value_t = UpstreamFormatArg::Ndjson)]
    pub to_format: UpstreamFormatArg,
    /// Suprime o resumo de *segment pruning* exibido em stderr.
    #[arg(short, long, default_value_t = false)]
    pub quiet: bool,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Gen(args) => handlers::run_gen(&args),
        Command::Analyze(args) => handlers::run_analyze(&args),
        Command::Filter(args) => handlers::run_filter(&args),
        Command::Proxy(args) => handlers::run_proxy(&args),
        Command::Replay(args) => handlers::run_replay(&args),
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;

    use super::Cli;

    #[test]
    fn cli_command_definitions_have_no_flag_or_id_conflicts() {
        Cli::command().debug_assert();
    }
}
