use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use siftlog_core::ports::SystemClock;
use siftlog_core::trace::{BufferedSpan, SampledTrace, TraceSampler, TraceSamplerStats};
use tokio::sync::mpsc;
use tokio::time::MissedTickBehavior;

use crate::otlp::DecodedSpan;
use crate::proxy::metrics::ProxyMetrics;
use crate::proxy::pipeline::OutboundLine;

pub(crate) type SpanBatch = Vec<DecodedSpan>;

/// Actor lock-free dono exclusivo do `TraceSampler<SystemClock, Vec<u8>>`.
/// Acumula spans por `trace_id`, executa *Tail-Based Sampling* na expiração da janela e drena tudo no shutdown.
pub(crate) async fn run_trace_actor(
    mut sampler: TraceSampler<SystemClock, Vec<u8>>,
    flush_interval: Duration,
    mut trace_rx: mpsc::Receiver<SpanBatch>,
    outbound_tx: mpsc::Sender<OutboundLine>,
    metrics: Arc<ProxyMetrics>,
) {
    let mut ticker = tokio::time::interval(flush_interval);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    ticker.tick().await;

    loop {
        tokio::select! {
            maybe_batch = trace_rx.recv() => {
                let Some(batch) = maybe_batch else {
                    break;
                };
                for span in batch {
                    let evicted = sampler.ingest(BufferedSpan {
                        meta: span.summary,
                        payload: span.raw_json,
                    });
                    emit_sampled_traces(evicted, &outbound_tx).await;
                }
                sync_trace_metrics(sampler.stats(), &metrics);
            }
            _ = ticker.tick() => {
                let expired = sampler.flush_expired();
                emit_sampled_traces(expired, &outbound_tx).await;
                sync_trace_metrics(sampler.stats(), &metrics);
            }
        }
    }

    let remaining = sampler.flush_all();
    emit_sampled_traces(remaining, &outbound_tx).await;
    sync_trace_metrics(sampler.stats(), &metrics);
}

async fn emit_sampled_traces(
    traces: Vec<SampledTrace<Vec<u8>>>,
    outbound_tx: &mpsc::Sender<OutboundLine>,
) {
    for trace in traces {
        for span in trace.spans {
            let _ = outbound_tx.send(span.payload).await;
        }
    }
}

fn sync_trace_metrics(stats: &TraceSamplerStats, metrics: &ProxyMetrics) {
    metrics
        .trace_spans_in
        .store(stats.spans_received, Ordering::Relaxed);
    metrics
        .trace_spans_out
        .store(stats.spans_kept, Ordering::Relaxed);
    metrics
        .traces_kept
        .store(stats.traces_kept_total(), Ordering::Relaxed);
    metrics
        .traces_dropped
        .store(stats.traces_dropped, Ordering::Relaxed);
}
