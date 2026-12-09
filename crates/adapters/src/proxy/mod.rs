//! Proxy HTTP assíncrono com Actor Pattern, *backpressure* limitado e `/metrics` Prometheus.

pub mod auth;
pub mod http;
pub mod metrics;
pub mod pipeline;
pub mod traces;

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use siftlog_core::policy::PolicySet;
use siftlog_core::ports::{SpikeAlert, SystemClock};
use siftlog_core::pricing::{PricingProfile, Vendor};
use siftlog_core::reducer::{LogReducer, ReducerConfig, ReducerError};
use siftlog_core::trace::{TraceSampler, TraceSamplerConfig, TraceSamplerError};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::archive::{
    ArchiveConfig, ArchiveError, FlightRecorder, S3ArchiveConfig, S3Error, S3Uploader,
};
use crate::ndjson::DEFAULT_MAX_LINE_BYTES;
use crate::proxy::auth::{ApiKey, UpstreamAuth};
use crate::proxy::http::{HttpState, build_router};
use crate::proxy::metrics::{MetricsSnapshot, ProxyMetrics};
use crate::proxy::pipeline::{
    AlertTarget, ForwardTarget, ForwarderConfig, PolicyReloader, UpstreamFormat,
    run_alert_dispatcher, run_archive_worker, run_forwarder, run_reducer_actor, run_s3_uploader,
};
use crate::proxy::traces::run_trace_actor;

pub const DEFAULT_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error(transparent)]
    Reducer(#[from] ReducerError),
    #[error(transparent)]
    TraceSampler(#[from] TraceSamplerError),
    #[error(transparent)]
    Archive(#[from] ArchiveError),
    #[error(transparent)]
    S3(#[from] S3Error),
    #[error("upload S3 requer --archive-dir configurado para staging atômico dos segmentos")]
    S3RequiresArchiveDir,
    #[error("erro ao vincular endereço TCP: {0}")]
    Bind(#[from] io::Error),
    #[error("queue_capacity deve ser >= 1")]
    InvalidQueueCapacity,
    #[error("max_body_bytes deve ser >= 256, recebido {0}")]
    InvalidMaxBodyBytes(usize),
}

/// Configuração completa do servidor proxy `siftlog`.
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub bind_addr: SocketAddr,
    pub reducer: ReducerConfig,
    /// Políticas declarativas iniciais por serviço (`siftlog.toml`).
    pub policies: PolicySet,
    /// Caminho opcional do arquivo `siftlog.toml` relido em hot-reload (`POST /admin/reload` / `SIGHUP`).
    pub policy_path: Option<PathBuf>,
    pub pricing: PricingProfile,
    pub drop_attributes: Vec<String>,
    pub upstream_url: Option<String>,
    /// URL HTTP opcional de destino para spans dos traces retidos pelo *Tail-Based Sampler*.
    pub trace_upstream_url: Option<String>,
    /// Configuração do *Tail-Based Sampler* para `/v1/traces` (OTLP Protobuf e JSON).
    pub trace_sampler: TraceSamplerConfig,
    pub upstream_format: UpstreamFormat,
    /// Autenticação opcional enviada nas chamadas HTTP ao upstream (`DD-API-KEY`, `Bearer` ou custom).
    pub upstream_auth: Option<UpstreamAuth>,
    /// Quando `true`, comprime micro-batches enviados ao upstream com `Content-Encoding: gzip`.
    pub upstream_gzip: bool,
    pub webhook_url: Option<String>,
    /// API Key opcional exigida em `/v1/logs` e `/api/v2/logs` (`Bearer` ou `DD-API-KEY`).
    pub api_key: Option<ApiKey>,
    /// Configuração opcional do *Flight Recorder* para arquivar 100% dos logs brutos comprimidos.
    pub archive: Option<ArchiveConfig>,
    /// Upload assíncrono opcional dos segmentos selados para armazenamento S3-compatible (`MinIO`/S3/R2).
    pub s3_archive: Option<S3ArchiveConfig>,
    pub queue_capacity: usize,
    pub max_body_bytes: usize,
    pub max_line_bytes: usize,
    pub flush_interval: Duration,
    pub batch_max_records: usize,
    pub batch_flush_interval: Duration,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 8080)),
            reducer: ReducerConfig::default(),
            policies: PolicySet::default(),
            policy_path: None,
            pricing: PricingProfile::for_vendor(Vendor::Datadog),
            drop_attributes: Vec::new(),
            upstream_url: None,
            trace_upstream_url: None,
            trace_sampler: TraceSamplerConfig::default(),
            upstream_format: UpstreamFormat::Ndjson,
            upstream_auth: None,
            upstream_gzip: false,
            webhook_url: None,
            api_key: None,
            archive: None,
            s3_archive: None,
            queue_capacity: 256,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_line_bytes: DEFAULT_MAX_LINE_BYTES,
            flush_interval: Duration::from_secs(5),
            batch_max_records: 200,
            batch_flush_interval: Duration::from_millis(500),
        }
    }
}

/// Handle do proxy em execução com acesso a endereço real, métricas e shutdown coordenado.
#[derive(Debug)]
pub struct RunningProxy {
    local_addr: SocketAddr,
    metrics: Arc<ProxyMetrics>,
    reloader: PolicyReloader,
    shutdown: CancellationToken,
    server_task: JoinHandle<Result<(), io::Error>>,
    actor_task: JoinHandle<()>,
    forwarder_task: JoinHandle<()>,
    trace_actor_task: JoinHandle<()>,
    trace_forwarder_task: JoinHandle<()>,
    archive_task: Option<JoinHandle<()>>,
    s3_task: Option<JoinHandle<()>>,
    alert_task: JoinHandle<()>,
}

impl RunningProxy {
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn metrics(&self) -> &ProxyMetrics {
        &self.metrics
    }

    pub fn reloader(&self) -> PolicyReloader {
        self.reloader.clone()
    }

    pub fn shutdown_token(&self) -> CancellationToken {
        self.shutdown.clone()
    }

    /// Inicia desligamento ordenado: fecha HTTP -> drena Actor + `flush_all()` -> drena Forwarder.
    /// Retorna o snapshot final de métricas já após o flush completo.
    pub async fn shutdown(self) -> Result<MetricsSnapshot, io::Error> {
        self.shutdown.cancel();
        let server_res = self.server_task.await;
        let _ = self.actor_task.await;
        let _ = self.forwarder_task.await;
        let _ = self.trace_actor_task.await;
        let _ = self.trace_forwarder_task.await;
        if let Some(archive_task) = self.archive_task {
            let _ = archive_task.await;
        }
        if let Some(s3_task) = self.s3_task {
            let _ = s3_task.await;
        }
        let _ = self.alert_task.await;
        let snapshot = self.metrics.snapshot();
        match server_res {
            Ok(Ok(())) => Ok(snapshot),
            Ok(Err(err)) => Err(err),
            Err(join_err) => Err(io::Error::other(join_err.to_string())),
        }
    }
}

/// Proxy completo executando 100% em processo (sem socket TCP) para testes E2E determinísticos.
#[derive(Debug)]
pub struct InMemoryProxy {
    router: Option<Router>,
    metrics: Arc<ProxyMetrics>,
    reloader: PolicyReloader,
    delivered_batches: Arc<Mutex<Vec<Vec<u8>>>>,
    delivered_trace_batches: Arc<Mutex<Vec<Vec<u8>>>>,
    alerts: Arc<Mutex<Vec<SpikeAlert>>>,
    actor_task: JoinHandle<()>,
    forwarder_task: JoinHandle<()>,
    trace_actor_task: JoinHandle<()>,
    trace_forwarder_task: JoinHandle<()>,
    archive_task: Option<JoinHandle<()>>,
    s3_task: Option<JoinHandle<()>>,
    alert_task: JoinHandle<()>,
}

impl InMemoryProxy {
    /// Clona o `Router` Axum real para envio de requisições via `tower::ServiceExt::oneshot`.
    pub fn router(&self) -> Option<Router> {
        self.router.clone()
    }

    pub fn metrics(&self) -> &ProxyMetrics {
        &self.metrics
    }

    pub fn reloader(&self) -> PolicyReloader {
        self.reloader.clone()
    }

    /// Fecha o canal de ingestão (drop do `Router`), drena Actor + `flush_all()` + Forwarder
    /// e retorna os batches de logs entregues ao upstream e os alertas disparados.
    pub async fn shutdown(self) -> (Vec<Vec<u8>>, Vec<SpikeAlert>) {
        let (logs, _traces, alerts) = self.shutdown_with_traces().await;
        (logs, alerts)
    }

    /// Shutdown completo retornando `(log_batches, trace_batches, alerts)` para testes OTLP E2E.
    pub async fn shutdown_with_traces(mut self) -> (Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<SpikeAlert>) {
        // Dropar o `Router` fecha `ingest_tx` e `trace_tx`, iniciando o shutdown ordenado em cascata!
        self.router.take();
        let _ = self.actor_task.await;
        let _ = self.forwarder_task.await;
        let _ = self.trace_actor_task.await;
        let _ = self.trace_forwarder_task.await;
        if let Some(archive_task) = self.archive_task {
            let _ = archive_task.await;
        }
        if let Some(s3_task) = self.s3_task {
            let _ = s3_task.await;
        }
        let _ = self.alert_task.await;

        let batches = self
            .delivered_batches
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let trace_batches = self
            .delivered_trace_batches
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let alerts = self.alerts.lock().map(|g| g.clone()).unwrap_or_default();
        (batches, trace_batches, alerts)
    }
}

struct SpawnedPipeline {
    router: Router,
    metrics: Arc<ProxyMetrics>,
    reloader: PolicyReloader,
    actor_task: JoinHandle<()>,
    forwarder_task: JoinHandle<()>,
    trace_actor_task: JoinHandle<()>,
    trace_forwarder_task: JoinHandle<()>,
    archive_task: Option<JoinHandle<()>>,
    s3_task: Option<JoinHandle<()>>,
    alert_task: JoinHandle<()>,
}

fn spawn_pipeline(
    config: ProxyConfig,
    forward_target: ForwardTarget,
    trace_forward_target: ForwardTarget,
    alert_target: AlertTarget,
) -> Result<SpawnedPipeline, ProxyError> {
    if config.queue_capacity == 0 {
        return Err(ProxyError::InvalidQueueCapacity);
    }
    if config.max_body_bytes < 256 {
        return Err(ProxyError::InvalidMaxBodyBytes(config.max_body_bytes));
    }
    if config.s3_archive.is_some() && config.archive.is_none() {
        return Err(ProxyError::S3RequiresArchiveDir);
    }

    let reducer = LogReducer::with_policies(config.reducer, config.policies, SystemClock)?;
    let metrics = Arc::new(ProxyMetrics::default());

    let (ingest_tx, ingest_rx) = mpsc::channel(config.queue_capacity);
    let (control_tx, control_rx) = mpsc::channel(16);
    let (outbound_tx, outbound_rx) = mpsc::channel(config.queue_capacity.saturating_mul(4));
    let (alert_tx, alert_rx) = mpsc::channel(64);
    let reloader = PolicyReloader::new(config.policy_path, control_tx, Arc::clone(&metrics));

    let (archive_tx, archive_task, s3_task) = spawn_archive_tasks(
        config.archive,
        config.s3_archive,
        config.queue_capacity,
        &metrics,
    )?;
    let (trace_tx, trace_actor_task, trace_forwarder_task) = spawn_trace_tasks(
        config.trace_sampler,
        config.queue_capacity,
        ForwarderConfig {
            target: trace_forward_target,
            upstream_format: UpstreamFormat::Ndjson,
            upstream_auth: config.upstream_auth.clone(),
            upstream_gzip: config.upstream_gzip,
            batch_max_records: config.batch_max_records,
            batch_flush_interval: config.batch_flush_interval,
            request_timeout: Duration::from_secs(5),
        },
        &metrics,
    )?;
    let alert_task = tokio::spawn(run_alert_dispatcher(alert_target, alert_rx));

    let forwarder_task = tokio::spawn(run_forwarder(
        ForwarderConfig {
            target: forward_target,
            upstream_format: config.upstream_format,
            upstream_auth: config.upstream_auth,
            upstream_gzip: config.upstream_gzip,
            batch_max_records: config.batch_max_records,
            batch_flush_interval: config.batch_flush_interval,
            request_timeout: Duration::from_secs(5),
        },
        outbound_rx,
        Arc::clone(&metrics),
    ));
    let actor_task = tokio::spawn(run_reducer_actor(
        reducer,
        config.drop_attributes,
        config.flush_interval,
        ingest_rx,
        control_rx,
        outbound_tx,
        archive_tx,
        alert_tx,
        Arc::clone(&metrics),
    ));

    let max_decompressed_bytes = config.max_body_bytes.saturating_mul(4);
    let router = build_router(
        HttpState {
            ingest_tx,
            trace_tx,
            reloader: reloader.clone(),
            queue_capacity: config.queue_capacity,
            max_line_bytes: config.max_line_bytes,
            max_decompressed_bytes,
            metrics: Arc::clone(&metrics),
            pricing: Arc::new(config.pricing),
            api_key: config.api_key.map(Arc::new),
        },
        config.max_body_bytes,
    );

    Ok(SpawnedPipeline {
        router,
        metrics,
        reloader,
        actor_task,
        forwarder_task,
        trace_actor_task,
        trace_forwarder_task,
        archive_task,
        s3_task,
        alert_task,
    })
}

type ArchiveTasks = (
    Option<mpsc::Sender<crate::proxy::pipeline::ArchiveItem>>,
    Option<JoinHandle<()>>,
    Option<JoinHandle<()>>,
);

fn spawn_archive_tasks(
    archive: Option<ArchiveConfig>,
    s3_archive: Option<S3ArchiveConfig>,
    queue_capacity: usize,
    metrics: &Arc<ProxyMetrics>,
) -> Result<ArchiveTasks, ProxyError> {
    let (s3_tx, s3_task) = match s3_archive {
        Some(s3_cfg) => {
            let uploader = S3Uploader::new(s3_cfg)?;
            let (tx, rx) = mpsc::channel(32);
            let handle = tokio::spawn(run_s3_uploader(uploader, rx, Arc::clone(metrics)));
            (Some(tx), Some(handle))
        }
        None => (None, None),
    };

    let (archive_tx, archive_task) = match archive {
        Some(archive_cfg) => {
            let recorder = FlightRecorder::open(archive_cfg)?;
            let (tx, rx) = mpsc::channel(queue_capacity.saturating_mul(8));
            let archive_metrics = Arc::clone(metrics);
            let handle = tokio::task::spawn_blocking(move || {
                run_archive_worker(recorder, rx, s3_tx.as_ref(), &archive_metrics);
            });
            (Some(tx), Some(handle))
        }
        None => (None, None),
    };

    Ok((archive_tx, archive_task, s3_task))
}

type TraceTasks = (
    mpsc::Sender<crate::proxy::traces::SpanBatch>,
    JoinHandle<()>,
    JoinHandle<()>,
);

fn spawn_trace_tasks(
    sampler_cfg: TraceSamplerConfig,
    queue_capacity: usize,
    forwarder_cfg: ForwarderConfig,
    metrics: &Arc<ProxyMetrics>,
) -> Result<TraceTasks, ProxyError> {
    let trace_sampler = TraceSampler::new(sampler_cfg, SystemClock)?;
    let (trace_tx, trace_rx) = mpsc::channel(queue_capacity);
    let (trace_outbound_tx, trace_outbound_rx) = mpsc::channel(queue_capacity.saturating_mul(4));
    let trace_forwarder_task = tokio::spawn(run_forwarder(
        forwarder_cfg,
        trace_outbound_rx,
        Arc::clone(metrics),
    ));
    let trace_flush_interval = Duration::from_millis(
        u64::try_from(sampler_cfg.decision_wait_ms)
            .unwrap_or(1_000)
            .clamp(100, 1_000),
    );
    let trace_actor_task = tokio::spawn(run_trace_actor(
        trace_sampler,
        trace_flush_interval,
        trace_rx,
        trace_outbound_tx,
        Arc::clone(metrics),
    ));
    Ok((trace_tx, trace_actor_task, trace_forwarder_task))
}

/// Constrói o proxy completo em memória (mesmo Router, Actor e Forwarder, sem bind TCP).
pub fn build_in_memory_proxy(config: ProxyConfig) -> Result<InMemoryProxy, ProxyError> {
    let delivered_batches = Arc::new(Mutex::new(Vec::new()));
    let delivered_trace_batches = Arc::new(Mutex::new(Vec::new()));
    let alerts = Arc::new(Mutex::new(Vec::new()));

    let pipeline = spawn_pipeline(
        config,
        ForwardTarget::Memory(Arc::clone(&delivered_batches)),
        ForwardTarget::Memory(Arc::clone(&delivered_trace_batches)),
        AlertTarget::Memory(Arc::clone(&alerts)),
    )?;

    Ok(InMemoryProxy {
        router: Some(pipeline.router),
        metrics: pipeline.metrics,
        reloader: pipeline.reloader,
        delivered_batches,
        delivered_trace_batches,
        alerts,
        actor_task: pipeline.actor_task,
        forwarder_task: pipeline.forwarder_task,
        trace_actor_task: pipeline.trace_actor_task,
        trace_forwarder_task: pipeline.trace_forwarder_task,
        archive_task: pipeline.archive_task,
        s3_task: pipeline.s3_task,
        alert_task: pipeline.alert_task,
    })
}

/// Sobe o proxy HTTP assíncrono completo em TCP (Axum + Reducer Actor + Trace Actor + Forwarder + Alertas).
pub async fn start_proxy(config: ProxyConfig) -> Result<RunningProxy, ProxyError> {
    let bind_addr = config.bind_addr;
    let forward_target = match config.upstream_url.clone() {
        Some(url) => ForwardTarget::Http(url),
        None => ForwardTarget::Discard,
    };
    let trace_forward_target = match config.trace_upstream_url.clone() {
        Some(url) => ForwardTarget::Http(url),
        None => ForwardTarget::Discard,
    };
    let alert_target = AlertTarget::StderrAndWebhook(config.webhook_url.clone());

    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;

    let pipeline = spawn_pipeline(config, forward_target, trace_forward_target, alert_target)?;
    let shutdown = CancellationToken::new();

    let server_shutdown = shutdown.clone();
    let router = pipeline.router;
    let server_task = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                server_shutdown.cancelled().await;
            })
            .await
    });

    Ok(RunningProxy {
        local_addr,
        metrics: pipeline.metrics,
        reloader: pipeline.reloader,
        shutdown,
        server_task,
        actor_task: pipeline.actor_task,
        forwarder_task: pipeline.forwarder_task,
        trace_actor_task: pipeline.trace_actor_task,
        trace_forwarder_task: pipeline.trace_forwarder_task,
        archive_task: pipeline.archive_task,
        s3_task: pipeline.s3_task,
        alert_task: pipeline.alert_task,
    })
}
