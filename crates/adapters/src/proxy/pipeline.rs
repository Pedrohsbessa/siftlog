use std::io::Write as _;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use flate2::Compression;
use flate2::write::GzEncoder;
use serde::Serialize;
use siftlog_core::model::LogEvent;
use siftlog_core::policy::PolicySet;
use siftlog_core::ports::{AggregatedSummary, AlertNotifier, SpikeAlert, SpikeReason, SystemClock};
use siftlog_core::reducer::{EventDecision, LogReducer, ReducerStats};
use tokio::sync::{mpsc, oneshot};
use tokio::time::MissedTickBehavior;

use crate::archive::manifest::MANIFEST_FILE_NAME;
use crate::archive::{FlightRecorder, S3Uploader, SealedSegment};
use crate::policy_config::load_policy_file;
use crate::proxy::auth::UpstreamAuth;
use crate::proxy::metrics::ProxyMetrics;

/// Formato de serialização usado pelo Forwarder ao enviar micro-batches ao upstream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UpstreamFormat {
    #[default]
    Ndjson,
    JsonArray,
}

/// Registro enxuto encaminhado ao Reducer Actor (sem reter AST `serde_json::Map` na fila).
#[derive(Debug)]
pub(crate) struct IncomingRecord {
    pub raw_json: Vec<u8>,
    pub event: LogEvent,
}

pub(crate) type IngestBatch = Vec<IncomingRecord>;
pub(crate) type OutboundLine = Vec<u8>;
pub(crate) type ArchiveItem = (Vec<u8>, LogEvent);

/// Lote atômico de upload frio: primeiro o segmento `.jsonl.gz`, depois o `manifest.jsonl`.
#[derive(Debug)]
pub(crate) struct S3SegmentUpload {
    pub segment_name: String,
    pub segment_bytes: Vec<u8>,
    pub manifest_bytes: Vec<u8>,
}

/// Resultado retornado após um hot-reload atômico de políticas por serviço.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PolicyReloadOutcome {
    pub generation: u64,
    pub services_count: usize,
}

pub(crate) enum ControlCommand {
    ApplyPolicy {
        policies: PolicySet,
        reply: oneshot::Sender<Result<PolicyReloadOutcome, String>>,
    },
}

/// Handle clonável para disparar hot-reload sem restart (via `POST /admin/reload` ou `SIGHUP`).
#[derive(Debug, Clone)]
pub struct PolicyReloader {
    config_path: Option<PathBuf>,
    control_tx: mpsc::Sender<ControlCommand>,
    metrics: Arc<ProxyMetrics>,
}

impl PolicyReloader {
    pub(crate) const fn new(
        config_path: Option<PathBuf>,
        control_tx: mpsc::Sender<ControlCommand>,
        metrics: Arc<ProxyMetrics>,
    ) -> Self {
        Self {
            config_path,
            control_tx,
            metrics,
        }
    }

    /// Relê e valida `siftlog.toml` fora do Actor (em `spawn_blocking`) e aplica atomicamente.
    pub async fn reload_from_disk(&self) -> Result<PolicyReloadOutcome, String> {
        let Some(path) = self.config_path.clone() else {
            self.metrics
                .policy_reload_errors
                .fetch_add(1, Ordering::Relaxed);
            return Err("nenhum arquivo --config configurado para hot-reload".to_owned());
        };

        let loaded = tokio::task::spawn_blocking(move || load_policy_file(&path))
            .await
            .map_err(|err| format!("falha interna ao ler arquivo de política: {err}"))
            .and_then(|res| res.map_err(|err| err.to_string()));

        let policies = match loaded {
            Ok(p) => p,
            Err(msg) => {
                self.metrics
                    .policy_reload_errors
                    .fetch_add(1, Ordering::Relaxed);
                return Err(msg);
            }
        };

        self.apply_policy(policies).await
    }

    /// Aplica diretamente um `PolicySet` validado no Actor do proxy.
    pub async fn apply_policy(&self, policies: PolicySet) -> Result<PolicyReloadOutcome, String> {
        if let Err(err) = policies.validate() {
            self.metrics
                .policy_reload_errors
                .fetch_add(1, Ordering::Relaxed);
            return Err(err.to_string());
        }

        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .control_tx
            .send(ControlCommand::ApplyPolicy {
                policies,
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            self.metrics
                .policy_reload_errors
                .fetch_add(1, Ordering::Relaxed);
            return Err("proxy em processo de desligamento".to_owned());
        }

        match reply_rx.await {
            Ok(Ok(outcome)) => Ok(outcome),
            Ok(Err(msg)) => {
                self.metrics
                    .policy_reload_errors
                    .fetch_add(1, Ordering::Relaxed);
                Err(msg)
            }
            Err(_) => {
                self.metrics
                    .policy_reload_errors
                    .fetch_add(1, Ordering::Relaxed);
                Err("canal de confirmação de reload encerrado".to_owned())
            }
        }
    }
}

/// Destino do Forwarder: HTTP real (`reqwest`), descarte local ou coletor em memória para testes.
#[derive(Debug, Clone)]
pub(crate) enum ForwardTarget {
    Http(String),
    Discard,
    Memory(Arc<Mutex<Vec<Vec<u8>>>>),
}

/// Destino do despachante de alertas: stderr + webhook opcional ou coletor em memória para testes.
#[derive(Debug, Clone)]
pub(crate) enum AlertTarget {
    StderrAndWebhook(Option<String>),
    Memory(Arc<Mutex<Vec<SpikeAlert>>>),
}

/// Configuração de envio do Forwarder HTTP.
#[derive(Debug, Clone)]
pub(crate) struct ForwarderConfig {
    pub target: ForwardTarget,
    pub upstream_format: UpstreamFormat,
    pub upstream_auth: Option<UpstreamAuth>,
    pub upstream_gzip: bool,
    pub batch_max_records: usize,
    pub batch_flush_interval: Duration,
    pub request_timeout: Duration,
}

#[derive(Serialize)]
struct SummaryPayload<'a> {
    siftlog_summary: bool,
    timestamp: i64,
    service: &'a str,
    level: &'static str,
    template: &'a str,
    count: u64,
    original_bytes: u64,
    first_seen_ms: i64,
    last_seen_ms: i64,
    sample_message: &'a str,
}

#[derive(Serialize)]
struct WebhookPayload<'a> {
    text: String,
    service: &'a str,
    severity: &'static str,
    template: &'a str,
    count_in_bucket: u64,
    baseline_ewma: f64,
    triggered_at_ms: i64,
}

struct ChannelNotifier {
    tx: mpsc::Sender<SpikeAlert>,
}

impl AlertNotifier for ChannelNotifier {
    fn notify(&mut self, alert: SpikeAlert) {
        // Nunca bloqueia o data plane se o webhook estiver lento.
        let _ = self.tx.try_send(alert);
    }
}

/// Actor dono exclusivo do `LogReducer<SystemClock>` (zero `Mutex` no hot path).
/// Drena toda a fila e executa `flush_all()` automaticamente quando os senders HTTP são dropados.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_reducer_actor(
    mut reducer: LogReducer<SystemClock>,
    drop_attributes: Vec<String>,
    flush_interval: Duration,
    mut ingest_rx: mpsc::Receiver<IngestBatch>,
    mut control_rx: mpsc::Receiver<ControlCommand>,
    outbound_tx: mpsc::Sender<OutboundLine>,
    archive_tx: Option<mpsc::Sender<ArchiveItem>>,
    alert_tx: mpsc::Sender<SpikeAlert>,
    metrics: Arc<ProxyMetrics>,
) {
    let mut notifier = ChannelNotifier { tx: alert_tx };
    let mut control_open = true;
    let mut policy_generation = 1_u64;

    let mut ticker = tokio::time::interval(flush_interval);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // Consome o tick imediato inicial.
    ticker.tick().await;

    loop {
        tokio::select! {
            maybe_batch = ingest_rx.recv() => {
                let Some(batch) = maybe_batch else {
                    break;
                };
                for record in batch {
                    handle_actor_record(
                        &mut reducer,
                        record,
                        &drop_attributes,
                        &mut notifier,
                        &outbound_tx,
                        archive_tx.as_ref(),
                        &metrics,
                    ).await;
                }
                sync_reducer_metrics(reducer.stats(), &metrics);
            }
            maybe_cmd = control_rx.recv(), if control_open => {
                match maybe_cmd {
                    Some(ControlCommand::ApplyPolicy { policies, reply }) => {
                        // Barreira causal limitada: drena lotes já enfileirados antes do reload
                        // para manter ordenação estrita sem starvation sob carga contínua.
                        let pending_limit = ingest_rx.max_capacity().max(1);
                        for _ in 0..pending_limit {
                            let Ok(batch) = ingest_rx.try_recv() else {
                                break;
                            };
                            for record in batch {
                                handle_actor_record(
                                    &mut reducer,
                                    record,
                                    &drop_attributes,
                                    &mut notifier,
                                    &outbound_tx,
                                    archive_tx.as_ref(),
                                    &metrics,
                                ).await;
                            }
                        }
                        sync_reducer_metrics(reducer.stats(), &metrics);

                        let services_count = policies.service_count();
                        let res = reducer.apply_policies(policies).map(|()| {
                            policy_generation += 1;
                            metrics.policy_reloads.fetch_add(1, Ordering::Relaxed);
                            PolicyReloadOutcome {
                                generation: policy_generation,
                                services_count,
                            }
                        }).map_err(|err| err.to_string());
                        let _ = reply.send(res);
                    }
                    None => control_open = false,
                }
            }
            _ = ticker.tick() => {
                let summaries = reducer.flush_expired();
                emit_summaries(&summaries, &outbound_tx, &metrics).await;
                sync_reducer_metrics(reducer.stats(), &metrics);
            }
        }
    }

    // Graceful shutdown: drena todas as janelas abertas antes de fechar `outbound_tx`.
    let remaining = reducer.flush_all();
    emit_summaries(&remaining, &outbound_tx, &metrics).await;
    sync_reducer_metrics(reducer.stats(), &metrics);
}

/// Worker bloqueante dedicado (executado em `spawn_blocking`) para gravar 100% dos logs no *Flight Recorder*.
pub(crate) fn run_archive_worker(
    mut recorder: FlightRecorder,
    mut archive_rx: mpsc::Receiver<ArchiveItem>,
    s3_tx: Option<&mpsc::Sender<S3SegmentUpload>>,
    metrics: &ProxyMetrics,
) {
    while let Some((raw, event)) = archive_rx.blocking_recv() {
        match recorder.append(&raw, &event) {
            Ok(maybe_sealed) => {
                metrics.archive_events.fetch_add(1, Ordering::Relaxed);
                if let Some(sealed) = maybe_sealed {
                    handle_sealed_segment(&recorder, &sealed, s3_tx, metrics);
                }
            }
            Err(_) => {
                metrics.archive_errors.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    match recorder.flush() {
        Ok(Some(sealed)) => {
            handle_sealed_segment(&recorder, &sealed, s3_tx, metrics);
        }
        Ok(None) => {}
        Err(_) => {
            metrics.archive_errors.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn handle_sealed_segment(
    recorder: &FlightRecorder,
    sealed: &SealedSegment,
    s3_tx: Option<&mpsc::Sender<S3SegmentUpload>>,
    metrics: &ProxyMetrics,
) {
    if sealed.eviction.segments_evicted > 0 {
        metrics
            .archive_evicted_segments
            .fetch_add(sealed.eviction.segments_evicted, Ordering::Relaxed);
    }

    let Some(tx) = s3_tx else {
        return;
    };
    let seg_path = recorder.dir().join(&sealed.metadata.file_name);
    let manifest_path = recorder.dir().join(MANIFEST_FILE_NAME);
    match (std::fs::read(&seg_path), std::fs::read(&manifest_path)) {
        (Ok(segment_bytes), Ok(manifest_bytes)) => {
            let job = S3SegmentUpload {
                segment_name: sealed.metadata.file_name.clone(),
                segment_bytes,
                manifest_bytes,
            };
            if tx.try_send(job).is_err() {
                metrics.archive_s3_errors.fetch_add(1, Ordering::Relaxed);
            }
        }
        _ => {
            metrics.archive_s3_errors.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Task assíncrona dedicada ao upload S3-compatible de segmentos fechados e manifesto.
pub(crate) async fn run_s3_uploader(
    uploader: S3Uploader,
    mut s3_rx: mpsc::Receiver<S3SegmentUpload>,
    metrics: Arc<ProxyMetrics>,
) {
    while let Some(job) = s3_rx.recv().await {
        match uploader
            .put_object(&job.segment_name, job.segment_bytes, "application/gzip")
            .await
        {
            Ok(()) => {
                if uploader
                    .put_object(
                        MANIFEST_FILE_NAME,
                        job.manifest_bytes,
                        "application/x-ndjson",
                    )
                    .await
                    .is_ok()
                {
                    metrics.archive_s3_uploads.fetch_add(1, Ordering::Relaxed);
                } else {
                    metrics.archive_s3_errors.fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(_) => {
                metrics.archive_s3_errors.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

async fn handle_actor_record(
    reducer: &mut LogReducer<SystemClock>,
    record: IncomingRecord,
    base_drop_attributes: &[String],
    notifier: &mut ChannelNotifier,
    outbound_tx: &mpsc::Sender<OutboundLine>,
    archive_tx: Option<&mpsc::Sender<ArchiveItem>>,
    metrics: &ProxyMetrics,
) {
    if let Some(tx) = archive_tx {
        let _ = tx
            .send((record.raw_json.clone(), record.event.clone()))
            .await;
    }
    process_incoming_record(
        reducer,
        record,
        base_drop_attributes,
        notifier,
        outbound_tx,
        metrics,
    )
    .await;
}

async fn process_incoming_record(
    reducer: &mut LogReducer<SystemClock>,
    record: IncomingRecord,
    base_drop_attributes: &[String],
    notifier: &mut ChannelNotifier,
    outbound_tx: &mpsc::Sender<OutboundLine>,
    metrics: &ProxyMetrics,
) {
    let (decision, flushed) = reducer.process(&record.event, notifier);
    emit_summaries(&flushed, outbound_tx, metrics).await;

    if matches!(decision, EventDecision::PassThrough { .. }) {
        let encoded = if reducer
            .policies()
            .has_drop_attributes_for(&record.event.service, base_drop_attributes)
        {
            strip_json_attributes(
                record.raw_json,
                reducer
                    .policies()
                    .drop_attributes_for(&record.event.service, base_drop_attributes),
            )
        } else {
            record.raw_json
        };
        let byte_len = (encoded.len() + 1) as u64;
        metrics.output_records.fetch_add(1, Ordering::Relaxed);
        metrics.output_bytes.fetch_add(byte_len, Ordering::Relaxed);
        let _ = outbound_tx.send(encoded).await;
    }
}

fn strip_json_attributes<'a>(
    raw_json: Vec<u8>,
    drop_keys: impl Iterator<Item = &'a str>,
) -> Vec<u8> {
    let Ok(serde_json::Value::Object(mut map)) = serde_json::from_slice(&raw_json) else {
        return raw_json;
    };
    let mut removed = false;
    for key in drop_keys {
        if map.remove(key).is_some() {
            removed = true;
        }
    }
    if !removed {
        return raw_json;
    }
    serde_json::to_vec(&map).unwrap_or(raw_json)
}

async fn emit_summaries(
    summaries: &[AggregatedSummary],
    outbound_tx: &mpsc::Sender<OutboundLine>,
    metrics: &ProxyMetrics,
) {
    for summary in summaries {
        let payload = SummaryPayload {
            siftlog_summary: true,
            timestamp: summary.last_seen_ms,
            service: &summary.service,
            level: summary.severity.as_str(),
            template: &summary.template,
            count: summary.count,
            original_bytes: summary.total_bytes,
            first_seen_ms: summary.first_seen_ms,
            last_seen_ms: summary.last_seen_ms,
            sample_message: &summary.sample_message,
        };
        if let Ok(encoded) = serde_json::to_vec(&payload) {
            let byte_len = (encoded.len() + 1) as u64;
            metrics.output_records.fetch_add(1, Ordering::Relaxed);
            metrics.output_bytes.fetch_add(byte_len, Ordering::Relaxed);
            let _ = outbound_tx.send(encoded).await;
        }
    }
}

fn sync_reducer_metrics(stats: &ReducerStats, metrics: &ProxyMetrics) {
    metrics
        .input_events
        .store(stats.input_events, Ordering::Relaxed);
    metrics
        .input_bytes
        .store(stats.input_bytes, Ordering::Relaxed);
    metrics
        .aggregated_events
        .store(stats.aggregated_events, Ordering::Relaxed);
    metrics
        .emitted_summaries
        .store(stats.emitted_summaries, Ordering::Relaxed);
    metrics
        .dropped_by_spike
        .store(stats.dropped_by_spike, Ordering::Relaxed);
    metrics
        .dropped_by_policy
        .store(stats.dropped_by_policy, Ordering::Relaxed);
    metrics
        .spike_alerts
        .store(stats.spike_alerts, Ordering::Relaxed);
}

/// Task responsável por agrupar linhas filtradas em micro-batches e enviá-las ao upstream HTTP.
pub(crate) async fn run_forwarder(
    config: ForwarderConfig,
    mut outbound_rx: mpsc::Receiver<OutboundLine>,
    metrics: Arc<ProxyMetrics>,
) {
    let client = reqwest::Client::builder()
        .timeout(config.request_timeout)
        .build()
        .ok();

    let mut buffer: Vec<OutboundLine> = Vec::with_capacity(config.batch_max_records);
    let mut ticker = tokio::time::interval(config.batch_flush_interval);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    ticker.tick().await;

    loop {
        tokio::select! {
            maybe_line = outbound_rx.recv() => {
                let Some(line) = maybe_line else {
                    break;
                };
                buffer.push(line);
                if buffer.len() >= config.batch_max_records {
                    flush_upstream(&config, client.as_ref(), &mut buffer, &metrics).await;
                }
            }
            _ = ticker.tick() => {
                if !buffer.is_empty() {
                    flush_upstream(&config, client.as_ref(), &mut buffer, &metrics).await;
                }
            }
        }
    }

    if !buffer.is_empty() {
        flush_upstream(&config, client.as_ref(), &mut buffer, &metrics).await;
    }
}

async fn flush_upstream(
    config: &ForwarderConfig,
    client: Option<&reqwest::Client>,
    buffer: &mut Vec<OutboundLine>,
    metrics: &ProxyMetrics,
) {
    let (raw_body, content_type) = encode_batch(buffer, config.upstream_format);
    buffer.clear();

    let (body, is_gzipped) = if config.upstream_gzip {
        match gzip_bytes(&raw_body) {
            Ok(compressed) => (compressed, true),
            Err(_) => (raw_body, false),
        }
    } else {
        (raw_body, false)
    };

    let url = match &config.target {
        ForwardTarget::Discard => return,
        ForwardTarget::Memory(store) => {
            if let Ok(mut guard) = store.lock() {
                guard.push(body);
            }
            return;
        }
        ForwardTarget::Http(url) => url.as_str(),
    };

    let Some(http) = client else {
        metrics.upstream_errors.fetch_add(1, Ordering::Relaxed);
        return;
    };

    let auth_header = config.upstream_auth.as_ref().map(UpstreamAuth::header_pair);

    // Retry curto para falhas transitórias sem travar o pipeline.
    let backoffs = [Duration::from_millis(50), Duration::from_millis(150)];
    for attempt in 0..=backoffs.len() {
        let mut req = http
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, content_type);
        if is_gzipped {
            req = req.header(reqwest::header::CONTENT_ENCODING, "gzip");
        }
        if let Some((ref name, ref val)) = auth_header {
            req = req.header(name.as_str(), val.as_str());
        }
        let resp = req.body(body.clone()).send().await;

        match resp {
            Ok(r) if r.status().is_success() => return,
            Ok(r) if r.status().is_client_error() => {
                metrics.upstream_errors.fetch_add(1, Ordering::Relaxed);
                return;
            }
            Ok(_) | Err(_) => {
                if let Some(&delay) = backoffs.get(attempt) {
                    tokio::time::sleep(delay).await;
                } else {
                    metrics.upstream_errors.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
}

fn gzip_bytes(input: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::with_capacity(input.len() / 3), Compression::fast());
    encoder.write_all(input)?;
    encoder.finish()
}

fn encode_batch(lines: &[OutboundLine], format: UpstreamFormat) -> (Vec<u8>, &'static str) {
    let approx_len: usize = lines.iter().map(|l| l.len() + 2).sum();
    match format {
        UpstreamFormat::Ndjson => {
            let mut out = Vec::with_capacity(approx_len);
            for line in lines {
                out.extend_from_slice(line);
                out.push(b'\n');
            }
            (out, "application/x-ndjson")
        }
        UpstreamFormat::JsonArray => {
            let mut out = Vec::with_capacity(approx_len + 2);
            out.push(b'[');
            for (idx, line) in lines.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(line);
            }
            out.push(b']');
            (out, "application/json")
        }
    }
}

/// Task dedicada ao envio assíncrono de alertas de spike (stderr/webhook ou coletor em memória).
pub(crate) async fn run_alert_dispatcher(
    target: AlertTarget,
    mut alert_rx: mpsc::Receiver<SpikeAlert>,
) {
    let webhook_url = match &target {
        AlertTarget::StderrAndWebhook(url) => url.clone(),
        AlertTarget::Memory(_) => None,
    };

    let client = if webhook_url.is_some() {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .build()
            .ok()
    } else {
        None
    };

    while let Some(alert) = alert_rx.recv().await {
        if let AlertTarget::Memory(store) = &target {
            if let Ok(mut guard) = store.lock() {
                guard.push(alert);
            }
            continue;
        }

        let reason = match alert.reason {
            SpikeReason::HardCapExceeded { cap } => format!("hard_cap>{cap}"),
            SpikeReason::AnomalyMultiplier { multiplier } => {
                format!("ewma>{multiplier:.1}x (base={:.1})", alert.baseline_ewma)
            }
        };
        let text = format!(
            "[siftlog SPIKE] service={} severity={} count={} ({}) template={}",
            alert.service,
            alert.severity.as_str(),
            alert.count_in_bucket,
            reason,
            alert.template,
        );
        eprintln!("{text}");

        if let (Some(url), Some(http)) = (webhook_url.as_deref(), client.as_ref()) {
            let payload = WebhookPayload {
                text,
                service: &alert.service,
                severity: alert.severity.as_str(),
                template: &alert.template,
                count_in_bucket: alert.count_in_bucket,
                baseline_ewma: alert.baseline_ewma,
                triggered_at_ms: alert.triggered_at_ms,
            };
            let _ = http.post(url).json(&payload).send().await;
        }
    }
}
