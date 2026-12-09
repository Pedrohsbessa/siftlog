#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

mod report;

use std::fs::File;
use std::io::{self, BufReader, BufWriter, ErrorKind, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use siftlog_adapters::filter::{FilterError, FilterOptions, filter_ndjson_stream};
use siftlog_adapters::generator::{GeneratorError, write_synthetic_logs};
use siftlog_adapters::ndjson::{DEFAULT_MAX_LINE_BYTES, ingest_ndjson_reader};
use siftlog_adapters::proxy::auth::ApiKey;
use siftlog_adapters::proxy::pipeline::UpstreamFormat;
use siftlog_adapters::proxy::{ProxyConfig, start_proxy};
use siftlog_core::analyzer::{AnalyzerConfig, FinOpsAnalyzer};
use siftlog_core::drain::DrainConfig;
use siftlog_core::ports::VecNotifier;
use siftlog_core::pricing::{PricingProfile, Vendor};
use siftlog_core::reducer::ReducerConfig;
use siftlog_core::spike::SpikeConfig;

#[derive(Debug, Parser)]
#[command(
    name = "siftlog",
    version,
    about = "Motor FinOps de observabilidade em Rust — Raio-X e redução inteligente de logs"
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
    Proxy(ProxyArgs),
}

#[derive(Debug, Args)]
struct GenArgs {
    /// Quantidade de linhas NDJSON a gerar.
    #[arg(long, default_value_t = 20_000)]
    count: usize,
    /// Seed determinística do gerador.
    #[arg(long, default_value_t = 42)]
    seed: u64,
    /// Arquivo de saída (se omitido, escreve em stdout).
    #[arg(short, long)]
    output: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum VendorArg {
    Datadog,
    Cloudwatch,
    Newrelic,
    GrafanaCloud,
    Custom,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    Table,
    Json,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum UpstreamFormatArg {
    Ndjson,
    JsonArray,
}

#[derive(Debug, Args)]
struct AnalyzeArgs {
    /// Arquivo NDJSON de entrada (se omitido, lê de stdin).
    file: Option<PathBuf>,
    /// Perfil tarifário do provedor de observabilidade.
    #[arg(long, value_enum, default_value_t = VendorArg::Datadog)]
    vendor: VendorArg,
    /// Preço por GB ingerido em USD (usado quando --vendor custom).
    #[arg(long, default_value_t = 0.50)]
    price_per_gb: f64,
    /// Preço por 1M de eventos indexados em USD (usado quando --vendor custom).
    #[arg(long, default_value_t = 0.0)]
    price_per_million: f64,
    /// Quantidade máxima de templates/atributos exibidos nos rankings.
    #[arg(long, default_value_t = 10)]
    top: usize,
    /// Fator multiplicador para projetar a amostra para um mês (ex: 720 se amostra = 1h).
    #[arg(long, default_value_t = 1.0)]
    monthly_scale: f64,
    /// Mínimo de repetições de um template INFO/DEBUG para sugerir agregação.
    #[arg(long, default_value_t = 5)]
    min_repetitions: u64,
    /// Fator médio estimado de compressão na agregação por janela.
    #[arg(long, default_value_t = 50)]
    aggregation_ratio: u64,
    /// Limite máximo de clusters Drain em memória (proteção anti-OOM).
    #[arg(long, default_value_t = 10_000)]
    max_clusters: usize,
    /// Formato de saída do relatório.
    #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
    format: OutputFormat,
}

#[derive(Debug, Args)]
struct FilterArgs {
    /// Arquivo NDJSON de entrada (se omitido, lê de stdin).
    file: Option<PathBuf>,
    /// Arquivo NDJSON de saída (se omitido, escreve em stdout).
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// Duração da janela de agregação de logs repetitivos em segundos.
    #[arg(long, default_value_t = 60)]
    window_secs: u64,
    /// Duração do bucket do *Spike Circuit Breaker* em segundos.
    #[arg(long, default_value_t = 10)]
    spike_bucket_secs: u64,
    /// Teto absoluto de eventos por bucket antes de abrir o circuit breaker.
    #[arg(long, default_value_t = 500)]
    spike_cap: u64,
    /// Multiplicador EWMA para detecção adaptativa de spikes.
    #[arg(long, default_value_t = 6.0)]
    spike_multiplier: f64,
    /// Intervalo mínimo em segundos entre alertas consecutivos do mesmo `(service, template)`.
    #[arg(long, default_value_t = 300)]
    alert_cooldown_secs: u64,
    /// Atributo JSON de topo a remover de eventos pass-through (pode repetir a flag).
    #[arg(long = "drop-attr")]
    drop_attrs: Vec<String>,
    /// Limite máximo de clusters Drain em memória (proteção anti-OOM).
    #[arg(long, default_value_t = 10_000)]
    max_clusters: usize,
    /// Suprime o resumo operacional exibido em stderr.
    #[arg(short, long, default_value_t = false)]
    quiet: bool,
}

#[derive(Debug, Args)]
struct ProxyArgs {
    /// Endereço e porta de escuta do proxy HTTP.
    #[arg(long, default_value = "127.0.0.1:8080")]
    listen: SocketAddr,
    /// URL HTTP de destino para envio dos logs reduzidos (omitir = modo local/dry-run).
    #[arg(long)]
    upstream: Option<String>,
    /// Formato dos micro-batches enviados ao upstream.
    #[arg(long, value_enum, default_value_t = UpstreamFormatArg::Ndjson)]
    upstream_format: UpstreamFormatArg,
    /// URL de webhook (Slack/Discord/HTTP) para alertas do *Spike Circuit Breaker*.
    #[arg(long)]
    webhook_url: Option<String>,
    /// Chave de API exigida em `/v1/logs` e `/api/v2/logs` (ou defina `SIFTLOG_API_KEY`).
    #[arg(long)]
    api_key: Option<String>,
    /// Perfil tarifário usado no cálculo da métrica `siftlog_estimated_savings_usd`.
    #[arg(long, value_enum, default_value_t = VendorArg::Datadog)]
    vendor: VendorArg,
    /// Preço por GB ingerido em USD (quando `--vendor custom`).
    #[arg(long, default_value_t = 0.50)]
    price_per_gb: f64,
    /// Preço por 1M de eventos indexados em USD (quando `--vendor custom`).
    #[arg(long, default_value_t = 0.0)]
    price_per_million: f64,
    /// Duração da janela de agregação de logs repetitivos em segundos.
    #[arg(long, default_value_t = 60)]
    window_secs: u64,
    /// Duração do bucket do *Spike Circuit Breaker* em segundos.
    #[arg(long, default_value_t = 10)]
    spike_bucket_secs: u64,
    /// Teto absoluto de eventos por bucket antes de abrir o circuit breaker.
    #[arg(long, default_value_t = 500)]
    spike_cap: u64,
    /// Multiplicador EWMA para detecção adaptativa de spikes.
    #[arg(long, default_value_t = 6.0)]
    spike_multiplier: f64,
    /// Intervalo mínimo em segundos entre alertas consecutivos do mesmo `(service, template)`.
    #[arg(long, default_value_t = 300)]
    alert_cooldown_secs: u64,
    /// Atributo JSON de topo a remover de eventos pass-through (pode repetir a flag).
    #[arg(long = "drop-attr")]
    drop_attrs: Vec<String>,
    /// Capacidade máxima de lotes na fila interna antes de responder HTTP 429.
    #[arg(long, default_value_t = 256)]
    queue_capacity: usize,
    /// Tamanho máximo de payload HTTP em KiB (acima disso retorna HTTP 413).
    #[arg(long, default_value_t = 4096)]
    max_body_kb: usize,
    /// Limite máximo de clusters Drain em memória (proteção anti-OOM).
    #[arg(long, default_value_t = 10_000)]
    max_clusters: usize,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Gen(args) => run_gen(&args),
        Command::Analyze(args) => run_analyze(&args),
        Command::Filter(args) => run_filter(&args),
        Command::Proxy(args) => run_proxy(&args),
    }
}

fn resolve_pricing(
    vendor: VendorArg,
    price_per_gb: f64,
    price_per_million: f64,
) -> Result<PricingProfile> {
    let profile = match vendor {
        VendorArg::Datadog => PricingProfile::for_vendor(Vendor::Datadog),
        VendorArg::Cloudwatch => PricingProfile::for_vendor(Vendor::CloudWatch),
        VendorArg::Newrelic => PricingProfile::for_vendor(Vendor::NewRelic),
        VendorArg::GrafanaCloud => PricingProfile::for_vendor(Vendor::GrafanaCloud),
        VendorArg::Custom => PricingProfile::custom("Custom", price_per_gb, price_per_million)?,
    };
    Ok(profile)
}

fn run_gen(args: &GenArgs) -> Result<()> {
    let result = if let Some(path) = &args.output {
        let file = File::create(path)
            .with_context(|| format!("não foi possível criar {}", path.display()))?;
        let mut writer = BufWriter::new(file);
        write_synthetic_logs(&mut writer, args.count, args.seed)?;
        writer.flush().map_err(GeneratorError::from)
    } else {
        let stdout = io::stdout();
        let mut writer = BufWriter::new(stdout.lock());
        let res = write_synthetic_logs(&mut writer, args.count, args.seed);
        if res.is_ok() {
            writer.flush().map_err(GeneratorError::from)
        } else {
            res
        }
    };

    match result {
        Ok(()) => Ok(()),
        Err(GeneratorError::Io(err)) if err.kind() == ErrorKind::BrokenPipe => Ok(()),
        Err(err) => Err(err.into()),
    }
}

fn run_analyze(args: &AnalyzeArgs) -> Result<()> {
    let pricing = resolve_pricing(args.vendor, args.price_per_gb, args.price_per_million)?;

    let config = AnalyzerConfig {
        drain: DrainConfig {
            max_clusters: args.max_clusters,
            ..DrainConfig::default()
        },
        min_repetitions: args.min_repetitions,
        aggregation_ratio: args.aggregation_ratio,
        monthly_scale: args.monthly_scale,
        ..AnalyzerConfig::default()
    };

    let mut analyzer = FinOpsAnalyzer::new(config)?;
    let started = Instant::now();

    if let Some(path) = &args.file {
        let file = File::open(path)
            .with_context(|| format!("não foi possível abrir {}", path.display()))?;
        let reader = BufReader::with_capacity(64 * 1024, file);
        ingest_ndjson_reader(reader, &mut analyzer, DEFAULT_MAX_LINE_BYTES)?;
    } else {
        let stdin = io::stdin();
        let reader = BufReader::with_capacity(64 * 1024, stdin.lock());
        ingest_ndjson_reader(reader, &mut analyzer, DEFAULT_MAX_LINE_BYTES)?;
    }

    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let finops_report = analyzer.build_report(&pricing, args.top);

    let output = match args.format {
        OutputFormat::Table => report::render_table(&finops_report, elapsed_ms),
        OutputFormat::Json => report::render_json(&finops_report, elapsed_ms)?,
    };

    let mut stdout = io::stdout().lock();
    if let Err(err) = writeln!(stdout, "{output}")
        && err.kind() != ErrorKind::BrokenPipe
    {
        return Err(err.into());
    }

    Ok(())
}

fn run_filter(args: &FilterArgs) -> Result<()> {
    let window_ms = i64::try_from(args.window_secs.saturating_mul(1_000)).unwrap_or(i64::MAX);
    let bucket_ms = i64::try_from(args.spike_bucket_secs.saturating_mul(1_000)).unwrap_or(i64::MAX);
    let alert_cooldown_ms =
        i64::try_from(args.alert_cooldown_secs.saturating_mul(1_000)).unwrap_or(i64::MAX);

    let options = FilterOptions {
        reducer: ReducerConfig {
            drain: DrainConfig {
                max_clusters: args.max_clusters,
                ..DrainConfig::default()
            },
            spike: SpikeConfig {
                bucket_ms,
                hard_cap_per_bucket: args.spike_cap,
                spike_multiplier: args.spike_multiplier,
                alert_cooldown_ms,
                ..SpikeConfig::default()
            },
            window_ms,
            ..ReducerConfig::default()
        },
        max_line_bytes: DEFAULT_MAX_LINE_BYTES,
        drop_attributes: args.drop_attrs.clone(),
    };

    let mut notifier = VecNotifier::default();
    let started = Instant::now();

    let result = run_filter_io(args, &options, &mut notifier);
    let outcome = match result {
        Ok(outcome) => outcome,
        Err(FilterError::Io(err)) if err.kind() == ErrorKind::BrokenPipe => return Ok(()),
        Err(err) => return Err(err.into()),
    };

    if !args.quiet {
        let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
        let summary = report::render_filter_summary(&outcome, notifier.alerts(), elapsed_ms);
        let mut stderr = io::stderr().lock();
        let _ = writeln!(stderr, "{summary}");
    }

    Ok(())
}

fn run_proxy(args: &ProxyArgs) -> Result<()> {
    let pricing = resolve_pricing(args.vendor, args.price_per_gb, args.price_per_million)?;
    let window_ms = i64::try_from(args.window_secs.saturating_mul(1_000)).unwrap_or(i64::MAX);
    let bucket_ms = i64::try_from(args.spike_bucket_secs.saturating_mul(1_000)).unwrap_or(i64::MAX);
    let alert_cooldown_ms =
        i64::try_from(args.alert_cooldown_secs.saturating_mul(1_000)).unwrap_or(i64::MAX);

    let api_key = resolve_api_key(args.api_key.as_deref())?;
    let auth_enabled = api_key.is_some();

    let config = ProxyConfig {
        bind_addr: args.listen,
        reducer: ReducerConfig {
            drain: DrainConfig {
                max_clusters: args.max_clusters,
                ..DrainConfig::default()
            },
            spike: SpikeConfig {
                bucket_ms,
                hard_cap_per_bucket: args.spike_cap,
                spike_multiplier: args.spike_multiplier,
                alert_cooldown_ms,
                ..SpikeConfig::default()
            },
            window_ms,
            ..ReducerConfig::default()
        },
        pricing: pricing.clone(),
        drop_attributes: args.drop_attrs.clone(),
        upstream_url: args.upstream.clone(),
        upstream_format: match args.upstream_format {
            UpstreamFormatArg::Ndjson => UpstreamFormat::Ndjson,
            UpstreamFormatArg::JsonArray => UpstreamFormat::JsonArray,
        },
        webhook_url: args.webhook_url.clone(),
        api_key,
        queue_capacity: args.queue_capacity,
        max_body_bytes: args.max_body_kb.saturating_mul(1024),
        flush_interval: Duration::from_secs(args.window_secs.clamp(1, 5)),
        ..ProxyConfig::default()
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("falha ao inicializar runtime Tokio")?;

    rt.block_on(async move {
        let proxy = start_proxy(config).await?;
        let addr = proxy.local_addr();
        let upstream_label = args.upstream.as_deref().unwrap_or("<local-discard>");

        eprintln!("==========================================================================");
        eprintln!("  siftlog proxy — Sidecar FinOps HTTP Assíncrono");
        eprintln!("==========================================================================");
        eprintln!("  Ingestão   : http://{addr}/v1/logs  |  http://{addr}/api/v2/logs");
        eprintln!("  Métricas   : http://{addr}/metrics  |  Health: http://{addr}/healthz");
        eprintln!("  Upstream   : {upstream_label}");
        eprintln!(
            "  Segurança  : {}",
            if auth_enabled {
                "API Key ativa (Authorization: Bearer / DD-API-KEY)"
            } else {
                "sem autenticação (defina SIFTLOG_API_KEY ou --api-key para proteger)"
            }
        );
        eprintln!(
            "  Política   : janela={}s | spike_cap={}/{}s | fila={} | body_max={} KiB",
            args.window_secs,
            args.spike_cap,
            args.spike_bucket_secs,
            args.queue_capacity,
            args.max_body_kb
        );
        eprintln!("  Pressione Ctrl+C para graceful shutdown (drena fila + flush final)...");

        wait_for_shutdown_signal().await;
        eprintln!("\n[siftlog] encerrando ordenadamente (drenando fila e janelas ativas)...");

        let final_snap = proxy.shutdown().await?;

        let savings = final_snap.estimated_savings_usd(&pricing);
        eprintln!(
            "[siftlog] encerrado: {} eventos ({}) -> {} registros ({}) | -{:.1}% bytes | economia estimada: ${:.4} | 429={} | spikes={}",
            final_snap.input_events,
            report::format_bytes(final_snap.input_bytes),
            final_snap.output_records,
            report::format_bytes(final_snap.output_bytes),
            final_snap.byte_reduction_ratio() * 100.0,
            savings,
            final_snap.backpressure_rejections,
            final_snap.spike_alerts,
        );
        Ok(())
    })
}

fn resolve_api_key(cli_value: Option<&str>) -> Result<Option<ApiKey>> {
    let raw = match cli_value {
        Some(v) => Some(v.to_owned()),
        None => std::env::var("SIFTLOG_API_KEY").ok(),
    };
    let Some(secret) = raw else {
        return Ok(None);
    };
    // Fail-closed: se o usuário configurou a flag/env mas passou vazio, recusa subir aberto.
    let Some(key) = ApiKey::new(secret) else {
        bail!("API key configurada (via --api-key ou SIFTLOG_API_KEY) não pode ser vazia");
    };
    Ok(Some(key))
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        let ctrl_c = async {
            let _ = tokio::signal::ctrl_c().await;
        };
        let terminate = async {
            if let Ok(mut sigterm) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            {
                sigterm.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            () = ctrl_c => {}
            () = terminate => {}
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn run_filter_io(
    args: &FilterArgs,
    options: &FilterOptions,
    notifier: &mut VecNotifier,
) -> Result<siftlog_adapters::filter::FilterOutcome, FilterError> {
    match (&args.file, &args.output) {
        (Some(in_path), Some(out_path)) => {
            let reader = BufReader::with_capacity(
                64 * 1024,
                File::open(in_path).map_err(siftlog_adapters::ndjson::IngestError::from)?,
            );
            let writer = BufWriter::with_capacity(
                64 * 1024,
                File::create(out_path).map_err(FilterError::Io)?,
            );
            filter_ndjson_stream(reader, writer, options, notifier)
        }
        (Some(in_path), None) => {
            let reader = BufReader::with_capacity(
                64 * 1024,
                File::open(in_path).map_err(siftlog_adapters::ndjson::IngestError::from)?,
            );
            let stdout = io::stdout();
            let writer = BufWriter::with_capacity(64 * 1024, stdout.lock());
            filter_ndjson_stream(reader, writer, options, notifier)
        }
        (None, Some(out_path)) => {
            let stdin = io::stdin();
            let reader = BufReader::with_capacity(64 * 1024, stdin.lock());
            let writer = BufWriter::with_capacity(
                64 * 1024,
                File::create(out_path).map_err(FilterError::Io)?,
            );
            filter_ndjson_stream(reader, writer, options, notifier)
        }
        (None, None) => {
            let stdin = io::stdin();
            let stdout = io::stdout();
            let reader = BufReader::with_capacity(64 * 1024, stdin.lock());
            let writer = BufWriter::with_capacity(64 * 1024, stdout.lock());
            filter_ndjson_stream(reader, writer, options, notifier)
        }
    }
}
