use std::fs::File;
use std::io::{self, BufReader, BufWriter, ErrorKind, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use siftlog_adapters::archive::{
    ArchiveConfig, ReplayError, ReplayQuery, replay_archive, replay_to_http,
};
use siftlog_adapters::filter::{FilterError, FilterOptions, filter_ndjson_stream};
use siftlog_adapters::generator::{GeneratorError, write_synthetic_logs};
use siftlog_adapters::ndjson::{DEFAULT_MAX_LINE_BYTES, ingest_ndjson_reader};
use siftlog_adapters::proxy::auth::{ApiKey, UpstreamAuth};
use siftlog_adapters::proxy::pipeline::UpstreamFormat;
use siftlog_adapters::proxy::{ProxyConfig, start_proxy};
use siftlog_core::analyzer::{AnalyzerConfig, FinOpsAnalyzer};
use siftlog_core::drain::DrainConfig;
use siftlog_core::ports::VecNotifier;
use siftlog_core::pricing::{PricingProfile, Vendor};
use siftlog_core::reducer::ReducerConfig;
use siftlog_core::spike::SpikeConfig;

use crate::{
    AnalyzeArgs, FilterArgs, GenArgs, OutputFormat, ProxyArgs, ReplayArgs, UpstreamFormatArg,
    VendorArg, report,
};

pub(crate) fn run_gen(args: &GenArgs) -> Result<()> {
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

pub(crate) fn run_analyze(args: &AnalyzeArgs) -> Result<()> {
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

pub(crate) fn run_filter(args: &FilterArgs) -> Result<()> {
    let window_ms = i64::try_from(args.window_secs.saturating_mul(1_000)).unwrap_or(i64::MAX);
    let bucket_ms = i64::try_from(args.spike_bucket_secs.saturating_mul(1_000)).unwrap_or(i64::MAX);
    let alert_cooldown_ms =
        i64::try_from(args.alert_cooldown_secs.saturating_mul(1_000)).unwrap_or(i64::MAX);

    let archive = args
        .archive_dir
        .as_deref()
        .map(|dir| build_archive_config(dir, args.segment_events));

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
        archive,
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

pub(crate) fn run_proxy(args: &ProxyArgs) -> Result<()> {
    let pricing = resolve_pricing(args.vendor, args.price_per_gb, args.price_per_million)?;
    let config = build_proxy_config(args, &pricing)?;
    let auth_enabled = config.api_key.is_some();
    let upstream_auth_enabled = config.upstream_auth.is_some();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("falha ao inicializar runtime Tokio")?;

    rt.block_on(async move {
        let proxy = start_proxy(config).await?;
        let addr = proxy.local_addr();
        let upstream_label = args.upstream.as_deref().unwrap_or("<local-discard>");
        let archive_label = args
            .archive_dir
            .as_ref()
            .map_or_else(|| "<desabilitado>".to_owned(), |p| p.display().to_string());

        eprintln!("==========================================================================");
        eprintln!("  siftlog proxy — Sidecar FinOps HTTP Assíncrono");
        eprintln!("==========================================================================");
        eprintln!("  Ingestão   : http://{addr}/v1/logs  |  http://{addr}/api/v2/logs");
        eprintln!("  Métricas   : http://{addr}/metrics  |  Health: http://{addr}/healthz");
        eprintln!(
            "  Upstream   : {upstream_label} (gzip={}, auth={})",
            args.upstream_gzip,
            if upstream_auth_enabled {
                args.upstream_auth_header.as_str()
            } else {
                "off"
            }
        );
        eprintln!("  Archive    : {archive_label}");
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
        eprintln!("\n[siftlog] encerrando ordenadamente (drenando fila, janelas e archive)...");

        let final_snap = proxy.shutdown().await?;
        let savings = final_snap.estimated_savings_usd(&pricing);
        eprintln!(
            "[siftlog] encerrado: {} eventos ({}) -> {} registros ({}) | -{:.1}% bytes | economia estimada: ${:.4} | archived={} | 429={} | spikes={}",
            final_snap.input_events,
            report::format_bytes(final_snap.input_bytes),
            final_snap.output_records,
            report::format_bytes(final_snap.output_bytes),
            final_snap.byte_reduction_ratio() * 100.0,
            savings,
            final_snap.archive_events,
            final_snap.backpressure_rejections,
            final_snap.spike_alerts,
        );
        Ok(())
    })
}

fn build_proxy_config(args: &ProxyArgs, pricing: &PricingProfile) -> Result<ProxyConfig> {
    let window_ms = i64::try_from(args.window_secs.saturating_mul(1_000)).unwrap_or(i64::MAX);
    let bucket_ms = i64::try_from(args.spike_bucket_secs.saturating_mul(1_000)).unwrap_or(i64::MAX);
    let alert_cooldown_ms =
        i64::try_from(args.alert_cooldown_secs.saturating_mul(1_000)).unwrap_or(i64::MAX);

    let api_key = resolve_api_key(args.api_key.as_deref())?;
    let upstream_auth =
        resolve_upstream_auth(args.upstream_api_key.as_deref(), &args.upstream_auth_header)?;
    let archive = args
        .archive_dir
        .as_deref()
        .map(|dir| build_archive_config(dir, args.segment_events));

    Ok(ProxyConfig {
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
        upstream_format: map_upstream_format(args.upstream_format),
        upstream_auth,
        upstream_gzip: args.upstream_gzip,
        webhook_url: args.webhook_url.clone(),
        api_key,
        archive,
        queue_capacity: args.queue_capacity,
        max_body_bytes: args.max_body_kb.saturating_mul(1024),
        flush_interval: Duration::from_secs(args.window_secs.clamp(1, 5)),
        ..ProxyConfig::default()
    })
}

pub(crate) fn run_replay(args: &ReplayArgs) -> Result<()> {
    let query = ReplayQuery {
        service: args.service.clone(),
        min_severity: args.min_severity.map(Into::into),
        from_ms: args.from_ms,
        to_ms: args.to_ms,
        contains: args.contains.clone(),
        limit: args.limit,
    };

    let started = Instant::now();
    let (outcome, target_label) = if let Some(url) = &args.to_url {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("falha ao inicializar runtime Tokio para replay HTTP")?;
        let fmt = map_upstream_format(args.to_format);
        let outcome = rt.block_on(replay_to_http(
            &args.archive_dir,
            &query,
            url,
            fmt,
            200,
            DEFAULT_MAX_LINE_BYTES,
        ))?;
        (outcome, url.clone())
    } else if let Some(out_path) = &args.output {
        let file = File::create(out_path)
            .with_context(|| format!("não foi possível criar {}", out_path.display()))?;
        let writer = BufWriter::with_capacity(64 * 1024, file);
        let outcome = replay_archive(&args.archive_dir, &query, writer, DEFAULT_MAX_LINE_BYTES)?;
        (outcome, out_path.display().to_string())
    } else {
        let stdout = io::stdout();
        let writer = BufWriter::with_capacity(64 * 1024, stdout.lock());
        match replay_archive(&args.archive_dir, &query, writer, DEFAULT_MAX_LINE_BYTES) {
            Ok(outcome) => (outcome, "stdout".to_owned()),
            Err(ReplayError::Io(err)) if err.kind() == ErrorKind::BrokenPipe => return Ok(()),
            Err(err) => return Err(err.into()),
        }
    };

    if !args.quiet {
        let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
        let summary = report::render_replay_summary(&outcome, &target_label, elapsed_ms);
        let mut stderr = io::stderr().lock();
        let _ = writeln!(stderr, "{summary}");
    }

    Ok(())
}

fn build_archive_config(dir: &Path, segment_events: u64) -> ArchiveConfig {
    let mut cfg = ArchiveConfig::new(dir);
    cfg.max_events_per_segment = segment_events;
    cfg
}

const fn map_upstream_format(arg: UpstreamFormatArg) -> UpstreamFormat {
    match arg {
        UpstreamFormatArg::Ndjson => UpstreamFormat::Ndjson,
        UpstreamFormatArg::JsonArray => UpstreamFormat::JsonArray,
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

fn resolve_api_key(cli_value: Option<&str>) -> Result<Option<ApiKey>> {
    let raw = match cli_value {
        Some(v) => Some(v.to_owned()),
        None => std::env::var("SIFTLOG_API_KEY").ok(),
    };
    let Some(secret) = raw else {
        return Ok(None);
    };
    let Some(key) = ApiKey::new(secret) else {
        bail!("API key configurada (via --api-key ou SIFTLOG_API_KEY) não pode ser vazia");
    };
    Ok(Some(key))
}

fn resolve_upstream_auth(
    cli_value: Option<&str>,
    header_spec: &str,
) -> Result<Option<UpstreamAuth>> {
    let raw = match cli_value {
        Some(v) => Some(v.to_owned()),
        None => std::env::var("SIFTLOG_UPSTREAM_API_KEY").ok(),
    };
    let Some(secret) = raw else {
        return Ok(None);
    };
    let Some(key) = ApiKey::new(secret) else {
        bail!(
            "chave de upstream (via --upstream-api-key ou SIFTLOG_UPSTREAM_API_KEY) não pode ser vazia"
        );
    };
    UpstreamAuth::from_header_spec(header_spec, key)
        .map(Some)
        .map_err(|msg| anyhow::anyhow!(msg))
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
