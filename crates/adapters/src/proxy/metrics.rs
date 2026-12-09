use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

use siftlog_core::pricing::PricingProfile;

/// Métricas operacionais e `FinOps` lock-free compartilhadas entre handlers HTTP, Actor e Forwarder.
#[derive(Debug, Default)]
pub struct ProxyMetrics {
    pub input_events: AtomicU64,
    pub input_bytes: AtomicU64,
    pub output_records: AtomicU64,
    pub output_bytes: AtomicU64,
    pub aggregated_events: AtomicU64,
    pub emitted_summaries: AtomicU64,
    pub dropped_by_spike: AtomicU64,
    pub dropped_by_policy: AtomicU64,
    pub spike_alerts: AtomicU64,
    pub malformed_lines: AtomicU64,
    pub backpressure_rejections: AtomicU64,
    pub upstream_errors: AtomicU64,
    pub auth_failures: AtomicU64,
    pub archive_events: AtomicU64,
    pub archive_errors: AtomicU64,
    pub archive_evicted_segments: AtomicU64,
    pub archive_s3_uploads: AtomicU64,
    pub archive_s3_errors: AtomicU64,
    pub policy_reloads: AtomicU64,
    pub policy_reload_errors: AtomicU64,
    pub otlp_logs_events: AtomicU64,
    pub trace_spans_in: AtomicU64,
    pub trace_spans_out: AtomicU64,
    pub traces_kept: AtomicU64,
    pub traces_dropped: AtomicU64,
}

/// Snapshot imutável das métricas do proxy.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MetricsSnapshot {
    pub input_events: u64,
    pub input_bytes: u64,
    pub output_records: u64,
    pub output_bytes: u64,
    pub aggregated_events: u64,
    pub emitted_summaries: u64,
    pub dropped_by_spike: u64,
    pub dropped_by_policy: u64,
    pub spike_alerts: u64,
    pub malformed_lines: u64,
    pub backpressure_rejections: u64,
    pub upstream_errors: u64,
    pub auth_failures: u64,
    pub archive_events: u64,
    pub archive_errors: u64,
    pub archive_evicted_segments: u64,
    pub archive_s3_uploads: u64,
    pub archive_s3_errors: u64,
    pub policy_reloads: u64,
    pub policy_reload_errors: u64,
    pub otlp_logs_events: u64,
    pub trace_spans_in: u64,
    pub trace_spans_out: u64,
    pub traces_kept: u64,
    pub traces_dropped: u64,
}

impl MetricsSnapshot {
    pub fn estimated_savings_usd(&self, pricing: &PricingProfile) -> f64 {
        let before = pricing.estimate_usd(self.input_bytes, self.input_events);
        let after = pricing.estimate_usd(self.output_bytes, self.output_records);
        (before - after).max(0.0)
    }

    pub fn byte_reduction_ratio(&self) -> f64 {
        if self.input_bytes == 0 {
            0.0
        } else {
            (self.input_bytes.saturating_sub(self.output_bytes) as f64) / (self.input_bytes as f64)
        }
    }
}

impl ProxyMetrics {
    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            input_events: self.input_events.load(Ordering::Relaxed),
            input_bytes: self.input_bytes.load(Ordering::Relaxed),
            output_records: self.output_records.load(Ordering::Relaxed),
            output_bytes: self.output_bytes.load(Ordering::Relaxed),
            aggregated_events: self.aggregated_events.load(Ordering::Relaxed),
            emitted_summaries: self.emitted_summaries.load(Ordering::Relaxed),
            dropped_by_spike: self.dropped_by_spike.load(Ordering::Relaxed),
            dropped_by_policy: self.dropped_by_policy.load(Ordering::Relaxed),
            spike_alerts: self.spike_alerts.load(Ordering::Relaxed),
            malformed_lines: self.malformed_lines.load(Ordering::Relaxed),
            backpressure_rejections: self.backpressure_rejections.load(Ordering::Relaxed),
            upstream_errors: self.upstream_errors.load(Ordering::Relaxed),
            auth_failures: self.auth_failures.load(Ordering::Relaxed),
            archive_events: self.archive_events.load(Ordering::Relaxed),
            archive_errors: self.archive_errors.load(Ordering::Relaxed),
            archive_evicted_segments: self.archive_evicted_segments.load(Ordering::Relaxed),
            archive_s3_uploads: self.archive_s3_uploads.load(Ordering::Relaxed),
            archive_s3_errors: self.archive_s3_errors.load(Ordering::Relaxed),
            policy_reloads: self.policy_reloads.load(Ordering::Relaxed),
            policy_reload_errors: self.policy_reload_errors.load(Ordering::Relaxed),
            otlp_logs_events: self.otlp_logs_events.load(Ordering::Relaxed),
            trace_spans_in: self.trace_spans_in.load(Ordering::Relaxed),
            trace_spans_out: self.trace_spans_out.load(Ordering::Relaxed),
            traces_kept: self.traces_kept.load(Ordering::Relaxed),
            traces_dropped: self.traces_dropped.load(Ordering::Relaxed),
        }
    }

    /// Exporta métricas no formato texto Prometheus (`text/plain; version=0.0.4`).
    pub fn render_prometheus(&self, pricing: &PricingProfile) -> String {
        let s = self.snapshot();
        let savings = s.estimated_savings_usd(pricing);
        let ratio = s.byte_reduction_ratio();

        let mut out = String::with_capacity(3584);
        for (name, help, val) in pipeline_counters(s) {
            write_counter(&mut out, name, help, val);
        }
        for (name, help, val) in archive_and_policy_counters(s) {
            write_counter(&mut out, name, help, val);
        }
        for (name, help, val) in otlp_and_trace_counters(s) {
            write_counter(&mut out, name, help, val);
        }

        let _ = writeln!(
            out,
            "# HELP siftlog_estimated_savings_usd Economia estimada acumulada em USD ({}).",
            pricing.label
        );
        let _ = writeln!(out, "# TYPE siftlog_estimated_savings_usd gauge");
        let _ = writeln!(out, "siftlog_estimated_savings_usd {savings:.6}");

        let _ = writeln!(
            out,
            "# HELP siftlog_byte_reduction_ratio Fracao de bytes reduzidos (0.0 a 1.0)."
        );
        let _ = writeln!(out, "# TYPE siftlog_byte_reduction_ratio gauge");
        let _ = writeln!(out, "siftlog_byte_reduction_ratio {ratio:.4}");

        out
    }
}

const fn pipeline_counters(s: MetricsSnapshot) -> [(&'static str, &'static str, u64); 13] {
    [
        (
            "siftlog_input_events_total",
            "Total de eventos de log recebidos pelo proxy.",
            s.input_events,
        ),
        (
            "siftlog_input_bytes_total",
            "Total de bytes de log recebidos pelo proxy.",
            s.input_bytes,
        ),
        (
            "siftlog_output_records_total",
            "Total de registros emitidos ao upstream (pass-through + resumos).",
            s.output_records,
        ),
        (
            "siftlog_output_bytes_total",
            "Total de bytes emitidos ao upstream apos reducao.",
            s.output_bytes,
        ),
        (
            "siftlog_aggregated_events_total",
            "Total de eventos repetitivos absorvidos por agregacao temporal.",
            s.aggregated_events,
        ),
        (
            "siftlog_emitted_summaries_total",
            "Total de eventos resumo emitidos ao fechar janelas.",
            s.emitted_summaries,
        ),
        (
            "siftlog_dropped_by_spike_total",
            "Total de eventos descartados pela amostragem logaritmica em spikes.",
            s.dropped_by_spike,
        ),
        (
            "siftlog_dropped_by_policy_total",
            "Total de eventos descartados no hot path por politica declarativa de servico.",
            s.dropped_by_policy,
        ),
        (
            "siftlog_spike_alerts_total",
            "Total de alertas emitidos pelo Spike Circuit Breaker.",
            s.spike_alerts,
        ),
        (
            "siftlog_malformed_lines_total",
            "Total de linhas ou payloads JSON malformados rejeitados.",
            s.malformed_lines,
        ),
        (
            "siftlog_backpressure_rejections_total",
            "Total de lotes rejeitados com HTTP 429 por fila cheia.",
            s.backpressure_rejections,
        ),
        (
            "siftlog_upstream_errors_total",
            "Total de falhas ao encaminhar micro-batches ao backend upstream.",
            s.upstream_errors,
        ),
        (
            "siftlog_auth_failures_total",
            "Total de requisicoes de ingestao rejeitadas com HTTP 401.",
            s.auth_failures,
        ),
    ]
}

const fn archive_and_policy_counters(s: MetricsSnapshot) -> [(&'static str, &'static str, u64); 7] {
    [
        (
            "siftlog_archive_events_total",
            "Total de eventos brutos gravados no Flight Recorder lossless.",
            s.archive_events,
        ),
        (
            "siftlog_archive_errors_total",
            "Total de erros ao gravar segmentos no Flight Recorder.",
            s.archive_errors,
        ),
        (
            "siftlog_archive_evicted_segments_total",
            "Total de segmentos antigos removidos pela politica de retencao.",
            s.archive_evicted_segments,
        ),
        (
            "siftlog_archive_s3_uploads_total",
            "Total de segmentos enviados com sucesso para armazenamento S3-compatible.",
            s.archive_s3_uploads,
        ),
        (
            "siftlog_archive_s3_errors_total",
            "Total de falhas ao enviar segmentos ou manifesto para armazenamento S3.",
            s.archive_s3_errors,
        ),
        (
            "siftlog_policy_reloads_total",
            "Total de hot-reloads de politica aplicados com sucesso sem restart.",
            s.policy_reloads,
        ),
        (
            "siftlog_policy_reload_errors_total",
            "Total de tentativas de hot-reload rejeitadas (politica anterior mantida).",
            s.policy_reload_errors,
        ),
    ]
}

const fn otlp_and_trace_counters(s: MetricsSnapshot) -> [(&'static str, &'static str, u64); 5] {
    [
        (
            "siftlog_otlp_logs_events_total",
            "Total de eventos de log ingeridos no formato OpenTelemetry OTLP (Protobuf ou JSON).",
            s.otlp_logs_events,
        ),
        (
            "siftlog_trace_spans_in_total",
            "Total de spans OTLP recebidos pelo Tail-Based Sampler.",
            s.trace_spans_in,
        ),
        (
            "siftlog_trace_spans_out_total",
            "Total de spans emitidos ao upstream de traces apos Tail-Based Sampling.",
            s.trace_spans_out,
        ),
        (
            "siftlog_traces_kept_total",
            "Total de traces completos retidos pelo Tail-Based Sampler (erros, lentos, novidade, amostra).",
            s.traces_kept,
        ),
        (
            "siftlog_traces_dropped_total",
            "Total de traces saudaveis e rapidos descartados pelo Tail-Based Sampler.",
            s.traces_dropped,
        ),
    ]
}

fn write_counter(out: &mut String, name: &str, help: &str, value: u64) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} counter");
    let _ = writeln!(out, "{name} {value}");
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use siftlog_core::pricing::Vendor;

    use super::*;

    #[test]
    fn renders_prometheus_metrics_with_savings_and_reduction_ratio() {
        let metrics = ProxyMetrics::default();
        metrics.input_events.store(100_000, Ordering::Relaxed);
        metrics.input_bytes.store(1_000_000_000, Ordering::Relaxed);
        metrics.output_records.store(10_000, Ordering::Relaxed);
        metrics.output_bytes.store(100_000_000, Ordering::Relaxed);
        metrics.aggregated_events.store(89_900, Ordering::Relaxed);
        metrics.emitted_summaries.store(100, Ordering::Relaxed);
        metrics.dropped_by_spike.store(100, Ordering::Relaxed);
        metrics.spike_alerts.store(2, Ordering::Relaxed);
        metrics.backpressure_rejections.store(3, Ordering::Relaxed);
        metrics.upstream_errors.store(1, Ordering::Relaxed);
        metrics.archive_evicted_segments.store(4, Ordering::Relaxed);
        metrics.archive_s3_uploads.store(7, Ordering::Relaxed);
        metrics.archive_s3_errors.store(0, Ordering::Relaxed);

        let snap = metrics.snapshot();
        assert_eq!(snap.input_events, 100_000);
        assert_eq!(snap.backpressure_rejections, 3);
        assert_eq!(snap.archive_evicted_segments, 4);
        assert_eq!(snap.archive_s3_uploads, 7);

        let text = metrics.render_prometheus(&PricingProfile::for_vendor(Vendor::CloudWatch));
        assert!(text.contains("# TYPE siftlog_input_events_total counter"));
        assert!(text.contains("siftlog_input_events_total 100000"));
        assert!(text.contains("siftlog_output_records_total 10000"));
        assert!(text.contains("siftlog_backpressure_rejections_total 3"));
        assert!(text.contains("siftlog_upstream_errors_total 1"));
        assert!(text.contains("siftlog_archive_evicted_segments_total 4"));
        assert!(text.contains("siftlog_archive_s3_uploads_total 7"));
        assert!(text.contains("siftlog_archive_s3_errors_total 0"));
        assert!(text.contains("siftlog_estimated_savings_usd 0.450000"));
        assert!(text.contains("siftlog_byte_reduction_ratio 0.9000"));
    }
}
