use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, ErrorKind, Write};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use siftlog_adapters::archive::{
    ArchiveConfig, ReplayError, ReplayQuery, RetentionPolicy, S3ArchiveConfig, replay_archive,
    replay_to_http,
};
use siftlog_adapters::filter::{FilterError, FilterOptions, filter_ndjson_stream};
use siftlog_adapters::generator::{GeneratorError, write_synthetic_logs};
use siftlog_adapters::ndjson::{DEFAULT_MAX_LINE_BYTES, ingest_ndjson_reader};
use siftlog_adapters::policy_config::load_policy_file;
use siftlog_adapters::proxy::auth::{ApiKey, UpstreamAuth};
use siftlog_adapters::proxy::pipeline::{PolicyReloader, UpstreamFormat};
use siftlog_adapters::proxy::{ProxyConfig, start_proxy};
use siftlog_core::analyzer::{AnalyzerConfig, FinOpsAnalyzer};
use siftlog_core::drain::DrainConfig;
use siftlog_core::policy::PolicySet;
use siftlog_core::ports::VecNotifier;
use siftlog_core::pricing::{PricingProfile, Vendor};
use siftlog_core::reducer::ReducerConfig;
use siftlog_core::spike::SpikeConfig;
use siftlog_core::trace::TraceSamplerConfig;

use crate::{
    AnalyzeArgs, ArchiveRetentionArgs, FilterArgs, GenArgs, OutputFormat, ProxyArgs, ReplayArgs,
    S3ArchiveArgs, UpstreamFormatArg, VendorArg, report,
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

    let archive = build_archive_config(&args.archive);
    let policies = resolve_policies(args.config.as_deref())?;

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
        policies,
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
    let initial_service_rules = config.policies.service_count();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("falha ao inicializar runtime Tokio")?;

    rt.block_on(async move {
        let proxy = start_proxy(config).await?;
        let addr = proxy.local_addr();
        let upstream_label = args.upstream.as_deref().unwrap_or("<local-discard>");
        let archive_label = format_archive_label(&args.archive, &args.s3);
        let config_label = args.config.as_ref().map_or_else(
            || "<nenhum> (somente flags CLI)".to_owned(),
            |p| {
                format!(
                    "{} ({initial_service_rules} serviços; hot-reload: POST /admin/reload ou SIGHUP)",
                    p.display()
                )
            },
        );

        eprintln!("==========================================================================");
        eprintln!("  siftlog proxy — Sidecar FinOps HTTP Assíncrono");
        eprintln!("==========================================================================");
        eprintln!("  Ingestão   : http://{addr}/v1/logs  |  http://{addr}/api/v2/logs  |  http://{addr}/v1/traces");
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
        eprintln!(
            "  Traces     : {} (wait={}s, slow>={}ms, sample={:.0}%)",
            args.trace.upstream.as_deref().unwrap_or("<local-discard>"),
            args.trace.wait_secs,
            args.trace.slow_ms,
            args.trace.sample_rate * 100.0,
        );
        eprintln!("  Archive    : {archive_label}");
        eprintln!("  Config     : {config_label}");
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

        let reloader = proxy.reloader();
        wait_for_shutdown_handling_sighup(reloader).await;
        eprintln!("\n[siftlog] encerrando ordenadamente (drenando fila, janelas e archive)...");

        let final_snap = proxy.shutdown().await?;
        let savings = final_snap.estimated_savings_usd(&pricing);
        eprintln!(
            "[siftlog] encerrado: {} eventos ({}) -> {} registros ({}) | -{:.1}% bytes | economia estimada: ${:.4} | archived={} (evicted={}, s3_ok={}, s3_err={}) | traces(kept={}, drop={}) | reloads={} | 429={} | spikes={}",
            final_snap.input_events,
            report::format_bytes(final_snap.input_bytes),
            final_snap.output_records,
            report::format_bytes(final_snap.output_bytes),
            final_snap.byte_reduction_ratio() * 100.0,
            savings,
            final_snap.archive_events,
            final_snap.archive_evicted_segments,
            final_snap.archive_s3_uploads,
            final_snap.archive_s3_errors,
            final_snap.traces_kept,
            final_snap.traces_dropped,
            final_snap.policy_reloads,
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
    let archive = build_archive_config(&args.archive);
    let s3_archive = resolve_s3_archive(&args.s3)?;
    let policies = resolve_policies(args.config.as_deref())?;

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
        policies,
        policy_path: args.config.clone(),
        pricing: pricing.clone(),
        drop_attributes: args.drop_attrs.clone(),
        upstream_url: args.upstream.clone(),
        trace_upstream_url: args.trace.upstream.clone(),
        trace_sampler: TraceSamplerConfig {
            decision_wait_ms: i64::try_from(args.trace.wait_secs.saturating_mul(1_000))
                .unwrap_or(i64::MAX),
            slow_threshold_ms: args.trace.slow_ms,
            healthy_sample_rate: args.trace.sample_rate,
            max_buffered_traces: args.trace.max_buffered,
            ..TraceSamplerConfig::default()
        },
        upstream_format: map_upstream_format(args.upstream_format),
        upstream_auth,
        upstream_gzip: args.upstream_gzip,
        webhook_url: args.webhook_url.clone(),
        api_key,
        archive,
        s3_archive,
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

fn build_archive_config(args: &ArchiveRetentionArgs) -> Option<ArchiveConfig> {
    let dir = args.archive_dir.as_deref()?;
    let mut cfg = ArchiveConfig::new(dir);
    cfg.max_events_per_segment = args.segment_events;
    cfg.retention = RetentionPolicy {
        max_total_bytes: args.archive_max_mb.map(|mb| mb.saturating_mul(1024 * 1024)),
        max_segments: args.archive_max_segments,
        max_age_ms: args
            .archive_ttl_secs
            .map(|secs| i64::try_from(secs.saturating_mul(1_000)).unwrap_or(i64::MAX)),
    };
    Some(cfg)
}

fn format_archive_label(archive: &ArchiveRetentionArgs, s3: &S3ArchiveArgs) -> String {
    let Some(dir) = &archive.archive_dir else {
        return "<desabilitado>".to_owned();
    };
    let mut label = dir.display().to_string();
    let mut ret_parts = Vec::new();
    if let Some(mb) = archive.archive_max_mb {
        ret_parts.push(format!("max={mb}MiB"));
    }
    if let Some(seg) = archive.archive_max_segments {
        ret_parts.push(format!("segs={seg}"));
    }
    if let Some(ttl) = archive.archive_ttl_secs {
        ret_parts.push(format!("ttl={ttl}s"));
    }
    if !ret_parts.is_empty() {
        let _ = write!(label, " [{}]", ret_parts.join(", "));
    }
    if let (Some(endpoint), Some(bucket)) = (&s3.endpoint, &s3.bucket) {
        let prefix = s3.prefix.trim().trim_matches('/');
        if prefix.is_empty() {
            let _ = write!(label, " -> {endpoint}/{bucket}");
        } else {
            let _ = write!(label, " -> {endpoint}/{bucket}/{prefix}");
        }
    }
    label
}

fn resolve_s3_archive(args: &S3ArchiveArgs) -> Result<Option<S3ArchiveConfig>> {
    let (endpoint, bucket) = match (&args.endpoint, &args.bucket) {
        (None, None) => return Ok(None),
        (Some(_), None) => bail!("--archive-s3-endpoint exige --archive-s3-bucket"),
        (None, Some(_)) => bail!("--archive-s3-bucket exige --archive-s3-endpoint"),
        (Some(ep), Some(b)) => (ep.clone(), b.clone()),
    };

    let raw_access = args
        .access_key
        .clone()
        .or_else(|| std::env::var("SIFTLOG_S3_ACCESS_KEY").ok())
        .or_else(|| std::env::var("AWS_ACCESS_KEY_ID").ok())
        .context(
            "credencial S3 ausente: defina --archive-s3-access-key, SIFTLOG_S3_ACCESS_KEY ou AWS_ACCESS_KEY_ID",
        )?;
    let raw_secret = args
        .secret_key
        .clone()
        .or_else(|| std::env::var("SIFTLOG_S3_SECRET_KEY").ok())
        .or_else(|| std::env::var("AWS_SECRET_ACCESS_KEY").ok())
        .context(
            "credencial S3 ausente: defina --archive-s3-secret-key, SIFTLOG_S3_SECRET_KEY ou AWS_SECRET_ACCESS_KEY",
        )?;

    let Some(access_key) = ApiKey::new(raw_access) else {
        bail!("Access Key S3 não pode ser vazia");
    };
    let Some(secret_key) = ApiKey::new(raw_secret) else {
        bail!("Secret Key S3 não pode ser vazia");
    };

    let cfg = S3ArchiveConfig {
        endpoint,
        bucket,
        prefix: args.prefix.clone(),
        region: args.region.clone(),
        access_key,
        secret_key,
    };
    cfg.validate()?;
    Ok(Some(cfg))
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

fn resolve_policies(path: Option<&std::path::Path>) -> Result<PolicySet> {
    let Some(cfg_path) = path else {
        return Ok(PolicySet::default());
    };
    load_policy_file(cfg_path)
        .with_context(|| format!("falha ao carregar política em {}", cfg_path.display()))
}

async fn wait_for_shutdown_handling_sighup(reloader: PolicyReloader) {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        let mut sighup =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => break,
                () = async {
                    if let Some(ref mut s) = sigterm {
                        let _ = s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => break,
                () = async {
                    if let Some(ref mut s) = sighup {
                        let _ = s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    match reloader.reload_from_disk().await {
                        Ok(out) => eprintln!(
                            "[siftlog] SIGHUP hot-reload aplicado (gen={}, services={})",
                            out.generation, out.services_count
                        ),
                        Err(err) => eprintln!(
                            "[siftlog] SIGHUP hot-reload rejeitado (política anterior mantida): {err}"
                        ),
                    }
                }
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = reloader;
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

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn maps_retention_flags_and_formats_archive_label_without_secrets() {
        let arch = ArchiveRetentionArgs {
            archive_dir: Some(PathBuf::from("/var/lib/siftlog/archive")),
            segment_events: 5_000,
            archive_max_mb: Some(128),
            archive_max_segments: Some(10),
            archive_ttl_secs: Some(3_600),
        };
        let cfg = build_archive_config(&arch).unwrap();
        assert_eq!(cfg.max_events_per_segment, 5_000);
        assert_eq!(cfg.retention.max_total_bytes, Some(128 * 1024 * 1024));
        assert_eq!(cfg.retention.max_segments, Some(10));
        assert_eq!(cfg.retention.max_age_ms, Some(3_600_000));

        let s3 = S3ArchiveArgs {
            endpoint: Some("http://minio:9000".to_owned()),
            bucket: Some("siftlog-cold".to_owned()),
            prefix: "/prod/".to_owned(),
            region: "us-east-1".to_owned(),
            access_key: Some("my_access".to_owned()),
            secret_key: Some("ultra_secret_password".to_owned()),
        };
        let label = format_archive_label(&arch, &s3);
        assert!(label.contains("max=128MiB"));
        assert!(label.contains("segs=10"));
        assert!(label.contains("ttl=3600s"));
        assert!(label.contains("http://minio:9000/siftlog-cold/prod"));
        assert!(!label.contains("ultra_secret_password"));
        assert!(!label.contains("my_access"));
    }

    #[test]
    fn resolves_s3_archive_fail_closed_when_incomplete() {
        let missing_bucket = S3ArchiveArgs {
            endpoint: Some("http://minio:9000".to_owned()),
            bucket: None,
            prefix: String::new(),
            region: "us-east-1".to_owned(),
            access_key: Some("ak".to_owned()),
            secret_key: Some("sk".to_owned()),
        };
        assert!(resolve_s3_archive(&missing_bucket).is_err());

        let valid = S3ArchiveArgs {
            endpoint: Some("http://minio:9000".to_owned()),
            bucket: Some("logs".to_owned()),
            prefix: "e2e".to_owned(),
            region: "us-east-1".to_owned(),
            access_key: Some("ak".to_owned()),
            secret_key: Some("sk".to_owned()),
        };
        let resolved = resolve_s3_archive(&valid).unwrap().unwrap();
        assert_eq!(resolved.bucket, "logs");
        assert_eq!(resolved.prefix, "e2e");
    }
}
