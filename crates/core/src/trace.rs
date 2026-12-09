//! Motor puro de *Tail-Based Sampling* para Traces distribuídos (ZERO I/O, memória limitada).

use std::collections::{HashMap, HashSet, VecDeque};

use thiserror::Error;

use crate::ports::Clock;

const MIN_DECISION_WAIT_MS: i64 = 100;
const MAX_KNOWN_OPERATIONS: usize = 4_096;

#[derive(Debug, Error, PartialEq)]
pub enum TraceSamplerError {
    #[error("decision_wait_ms deve ser >= {MIN_DECISION_WAIT_MS} ms, recebido {0}")]
    InvalidDecisionWaitMs(i64),
    #[error("healthy_sample_rate deve estar em [0.0, 1.0], recebido {0}")]
    InvalidSampleRate(f64),
    #[error("max_buffered_traces deve ser >= 1")]
    InvalidMaxBufferedTraces,
    #[error("max_spans_per_trace deve ser >= 1")]
    InvalidMaxSpansPerTrace,
}

/// Configuração do *Tail-Based Sampler* de traces com limites rígidos anti-OOM.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TraceSamplerConfig {
    /// Tempo de espera em ms para acumular spans de um trace antes da decisão final.
    pub decision_wait_ms: i64,
    /// Duração total (ms) acima da qual 100% do trace é retido (mesmo sem erro).
    pub slow_threshold_ms: u64,
    /// Taxa determinística de retenção (0.0 a 1.0) para traces saudáveis, rápidos e conhecidos.
    pub healthy_sample_rate: f64,
    /// Teto rígido de traces em buffer simultaneamente (evita OOM sob rajada).
    pub max_buffered_traces: usize,
    /// Teto rígido de spans retidos por trace individual (evita OOM em loops patológicos).
    pub max_spans_per_trace: usize,
}

impl Default for TraceSamplerConfig {
    fn default() -> Self {
        Self {
            decision_wait_ms: 5_000,
            slow_threshold_ms: 500,
            healthy_sample_rate: 0.05,
            max_buffered_traces: 4_096,
            max_spans_per_trace: 256,
        }
    }
}

impl TraceSamplerConfig {
    pub fn validate(&self) -> Result<(), TraceSamplerError> {
        if self.decision_wait_ms < MIN_DECISION_WAIT_MS {
            return Err(TraceSamplerError::InvalidDecisionWaitMs(
                self.decision_wait_ms,
            ));
        }
        if !self.healthy_sample_rate.is_finite() || !(0.0..=1.0).contains(&self.healthy_sample_rate)
        {
            return Err(TraceSamplerError::InvalidSampleRate(
                self.healthy_sample_rate,
            ));
        }
        if self.max_buffered_traces == 0 {
            return Err(TraceSamplerError::InvalidMaxBufferedTraces);
        }
        if self.max_spans_per_trace == 0 {
            return Err(TraceSamplerError::InvalidMaxSpansPerTrace);
        }
        Ok(())
    }
}

/// Metadados essenciais de um span usados na decisão de *Tail-Based Sampling*.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpanSummary {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
    pub service: String,
    pub name: String,
    pub start_time_ns: u64,
    pub end_time_ns: u64,
    pub is_error: bool,
    pub raw_bytes: usize,
}

/// Span armazenado temporariamente com seu payload genérico (desacoplado de JSON/Protobuf).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BufferedSpan<T> {
    pub meta: SpanSummary,
    pub payload: T,
}

/// Motivo pelo qual um trace completo foi retido pelo *Tail-Based Sampler*.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraceKeepReason {
    Error,
    SlowTrace,
    NovelOperation,
    BaselineSampled,
}

/// Trace completo retido após a avaliação da janela de decisão.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SampledTrace<T> {
    pub trace_id: [u8; 16],
    pub reason: TraceKeepReason,
    pub duration_ms: u64,
    pub total_bytes: u64,
    pub spans: Vec<BufferedSpan<T>>,
}

/// Estatísticas consolidadas do `TraceSampler`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TraceSamplerStats {
    pub spans_received: u64,
    pub spans_kept: u64,
    pub spans_dropped: u64,
    pub traces_kept_error: u64,
    pub traces_kept_slow: u64,
    pub traces_kept_novel: u64,
    pub traces_kept_sampled: u64,
    pub traces_dropped: u64,
}

impl TraceSamplerStats {
    pub const fn traces_kept_total(&self) -> u64 {
        self.traces_kept_error
            + self.traces_kept_slow
            + self.traces_kept_novel
            + self.traces_kept_sampled
    }
}

#[derive(Debug)]
struct TraceBuffer<T> {
    first_seen_ms: i64,
    min_start_ns: u64,
    max_end_ns: u64,
    has_error: bool,
    has_novel_op: bool,
    total_bytes: u64,
    spans: Vec<BufferedSpan<T>>,
}

/// Motor de *Tail-Based Sampling* que acumula spans por `trace_id` e decide o trace inteiro.
#[derive(Debug)]
pub struct TraceSampler<C: Clock, T> {
    clock: C,
    config: TraceSamplerConfig,
    buffers: HashMap<[u8; 16], TraceBuffer<T>>,
    insertion_order: VecDeque<[u8; 16]>,
    known_operations: HashMap<String, HashSet<String>>,
    known_op_count: usize,
    stats: TraceSamplerStats,
}

impl<C: Clock, T> TraceSampler<C, T> {
    pub fn new(config: TraceSamplerConfig, clock: C) -> Result<Self, TraceSamplerError> {
        config.validate()?;
        Ok(Self {
            clock,
            config,
            buffers: HashMap::new(),
            insertion_order: VecDeque::new(),
            known_operations: HashMap::new(),
            known_op_count: 0,
            stats: TraceSamplerStats::default(),
        })
    }

    pub const fn clock(&self) -> &C {
        &self.clock
    }

    pub const fn stats(&self) -> &TraceSamplerStats {
        &self.stats
    }

    pub fn buffered_traces(&self) -> usize {
        self.buffers.len()
    }

    /// Ingere um span, retornando eventual trace decidido por pressão de capacidade ou expiração.
    pub fn ingest(&mut self, span: BufferedSpan<T>) -> Vec<SampledTrace<T>> {
        let now_ms = self.clock.now_ms();
        self.stats.spans_received += 1;

        let mut emitted = Vec::new();
        let trace_id = span.meta.trace_id;
        let is_novel = self.observe_operation(&span.meta.service, &span.meta.name);

        if !self.buffers.contains_key(&trace_id) {
            // Proteção anti-OOM: ejeta e decide o trace mais antigo se o buffer estiver cheio.
            while self.buffers.len() >= self.config.max_buffered_traces {
                let Some(oldest_id) = self.insertion_order.pop_front() else {
                    break;
                };
                if let Some(buf) = self.buffers.remove(&oldest_id)
                    && let Some(kept) = self.finalize_trace(oldest_id, buf)
                {
                    emitted.push(kept);
                }
            }

            self.insertion_order.push_back(trace_id);
            self.buffers.insert(
                trace_id,
                TraceBuffer {
                    first_seen_ms: now_ms,
                    min_start_ns: span.meta.start_time_ns,
                    max_end_ns: span.meta.end_time_ns,
                    has_error: span.meta.is_error,
                    has_novel_op: is_novel,
                    total_bytes: span.meta.raw_bytes as u64,
                    spans: vec![span],
                },
            );
            return emitted;
        }

        if let Some(buf) = self.buffers.get_mut(&trace_id) {
            if span.meta.start_time_ns > 0
                && (buf.min_start_ns == 0 || span.meta.start_time_ns < buf.min_start_ns)
            {
                buf.min_start_ns = span.meta.start_time_ns;
            }
            if span.meta.end_time_ns > buf.max_end_ns {
                buf.max_end_ns = span.meta.end_time_ns;
            }
            if span.meta.is_error {
                buf.has_error = true;
            }
            if is_novel {
                buf.has_novel_op = true;
            }
            if buf.spans.len() < self.config.max_spans_per_trace {
                buf.total_bytes += span.meta.raw_bytes as u64;
                buf.spans.push(span);
            } else {
                // Trace patológico acima do teto: garante visibilidade e contabiliza excesso.
                buf.has_error = true;
                self.stats.spans_dropped += 1;
            }
        }

        emitted
    }

    /// Avalia e emite todos os traces cuja janela `decision_wait_ms` já expirou.
    pub fn flush_expired(&mut self) -> Vec<SampledTrace<T>> {
        let now_ms = self.clock.now_ms();
        let wait_ms = self.config.decision_wait_ms;
        let mut emitted = Vec::new();

        while let Some(&front_id) = self.insertion_order.front() {
            let expired = self
                .buffers
                .get(&front_id)
                .is_none_or(|b| now_ms.saturating_sub(b.first_seen_ms) >= wait_ms);
            if !expired {
                break;
            }
            let _ = self.insertion_order.pop_front();
            if let Some(buf) = self.buffers.remove(&front_id)
                && let Some(kept) = self.finalize_trace(front_id, buf)
            {
                emitted.push(kept);
            }
        }

        emitted
    }

    /// Decide e drena todos os traces pendentes (usado no graceful shutdown).
    pub fn flush_all(&mut self) -> Vec<SampledTrace<T>> {
        let mut emitted = Vec::new();
        while let Some(id) = self.insertion_order.pop_front() {
            if let Some(buf) = self.buffers.remove(&id)
                && let Some(kept) = self.finalize_trace(id, buf)
            {
                emitted.push(kept);
            }
        }
        emitted
    }

    fn observe_operation(&mut self, service: &str, name: &str) -> bool {
        if self
            .known_operations
            .get(service)
            .is_some_and(|ops| ops.contains(name))
        {
            return false;
        }
        if self.known_op_count < MAX_KNOWN_OPERATIONS {
            let inserted = self
                .known_operations
                .entry(service.to_owned())
                .or_default()
                .insert(name.to_owned());
            if inserted {
                self.known_op_count += 1;
                return true;
            }
        }
        false
    }

    fn finalize_trace(
        &mut self,
        trace_id: [u8; 16],
        buf: TraceBuffer<T>,
    ) -> Option<SampledTrace<T>> {
        let duration_ms = buf.max_end_ns.saturating_sub(buf.min_start_ns) / 1_000_000;
        let span_count = buf.spans.len() as u64;

        let reason = if buf.has_error {
            self.stats.traces_kept_error += 1;
            Some(TraceKeepReason::Error)
        } else if duration_ms >= self.config.slow_threshold_ms {
            self.stats.traces_kept_slow += 1;
            Some(TraceKeepReason::SlowTrace)
        } else if buf.has_novel_op {
            self.stats.traces_kept_novel += 1;
            Some(TraceKeepReason::NovelOperation)
        } else if deterministic_trace_sample(trace_id, self.config.healthy_sample_rate) {
            self.stats.traces_kept_sampled += 1;
            Some(TraceKeepReason::BaselineSampled)
        } else {
            None
        };

        if let Some(keep_reason) = reason {
            self.stats.spans_kept += span_count;
            Some(SampledTrace {
                trace_id,
                reason: keep_reason,
                duration_ms,
                total_bytes: buf.total_bytes,
                spans: buf.spans,
            })
        } else {
            self.stats.traces_dropped += 1;
            self.stats.spans_dropped += span_count;
            None
        }
    }
}

/// Amostragem determinística coerente baseada no `trace_id` (FNV-1a 64-bit -> [0.0, 1.0)).
pub fn deterministic_trace_sample(trace_id: [u8; 16], rate: f64) -> bool {
    if rate <= 0.0 {
        return false;
    }
    if rate >= 1.0 {
        return true;
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in trace_id {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    // Usa os 53 bits superiores para mapear uniformemente em [0.0, 1.0)
    let unit = ((hash >> 11) as f64) / ((1_u64 << 53) as f64);
    unit < rate
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::ManualClock;

    fn make_span(
        trace_num: u64,
        span_num: u64,
        service: &str,
        name: &str,
        duration_ms: u64,
        is_error: bool,
    ) -> BufferedSpan<()> {
        let mut trace_id = [0_u8; 16];
        trace_id[8..16].copy_from_slice(&trace_num.to_be_bytes());
        let span_id = span_num.to_be_bytes();
        let start = 1_700_000_000_000_000_000_u64;
        BufferedSpan {
            meta: SpanSummary {
                trace_id,
                span_id,
                service: service.to_owned(),
                name: name.to_owned(),
                start_time_ns: start,
                end_time_ns: start + duration_ms * 1_000_000,
                is_error,
                raw_bytes: 200,
            },
            payload: (),
        }
    }

    #[test]
    fn rejects_invalid_trace_sampler_configs() {
        assert!(matches!(
            TraceSampler::<ManualClock, ()>::new(
                TraceSamplerConfig {
                    decision_wait_ms: 50,
                    ..Default::default()
                },
                ManualClock::new(0),
            ),
            Err(TraceSamplerError::InvalidDecisionWaitMs(50))
        ));
        assert!(matches!(
            TraceSampler::<ManualClock, ()>::new(
                TraceSamplerConfig {
                    healthy_sample_rate: 1.5,
                    ..Default::default()
                },
                ManualClock::new(0),
            ),
            Err(TraceSamplerError::InvalidSampleRate(_))
        ));
    }

    #[test]
    fn keeps_100_percent_error_and_slow_traces_while_sampling_healthy_fast_traces() {
        let clock = ManualClock::new(1_000);
        let mut sampler = TraceSampler::new(
            TraceSamplerConfig {
                decision_wait_ms: 2_000,
                slow_threshold_ms: 500,
                healthy_sample_rate: 0.0, // descarta saudáveis conhecidos para determinismo exato
                max_buffered_traces: 1_000,
                max_spans_per_trace: 64,
            },
            clock,
        )
        .unwrap();

        // 1. Trace 1: primeiro saudável -> retido por NovelOperation
        let _ = sampler.ingest(make_span(1, 1, "api", "GET /items", 20, false));
        // 2. Traces 2..=21: 20 traces saudáveis e rápidos já conhecidos -> descartados!
        for tid in 2..=21 {
            let _ = sampler.ingest(make_span(tid, 1, "api", "GET /items", 25, false));
        }
        // 3. Trace 100: span raiz OK + span filho ERROR -> TODO o trace (2 spans!) retido!
        let _ = sampler.ingest(make_span(100, 1, "api", "GET /items", 30, false));
        let _ = sampler.ingest(make_span(100, 2, "db", "SELECT items", 15, true));
        // 4. Trace 200: lento (800ms >= 500ms) -> retido por SlowTrace!
        let _ = sampler.ingest(make_span(200, 1, "api", "GET /items", 800, false));

        assert_eq!(sampler.buffered_traces(), 23);

        // Antes da janela expirar -> 0 emitidos
        sampler.clock().set_ms(2_500);
        assert_eq!(sampler.flush_expired().len(), 0);

        // Após janela expirar (t=3500) -> apenas 3 traces retidos (1 novel + 1 error + 1 slow)!
        sampler.clock().set_ms(3_500);
        let kept = sampler.flush_expired();
        assert_eq!(kept.len(), 3);
        assert_eq!(kept[0].reason, TraceKeepReason::NovelOperation);
        assert_eq!(kept[1].reason, TraceKeepReason::Error);
        assert_eq!(kept[1].spans.len(), 2); // Raiz + filho preservados juntos!
        assert_eq!(kept[2].reason, TraceKeepReason::SlowTrace);
        assert_eq!(kept[2].duration_ms, 800);

        assert_eq!(sampler.stats().traces_dropped, 20);
        assert_eq!(sampler.stats().traces_kept_total(), 3);
        assert_eq!(sampler.stats().spans_kept, 4);
        assert_eq!(sampler.stats().spans_dropped, 20);
    }

    #[test]
    fn evicts_oldest_trace_under_buffer_pressure_preventing_oom() {
        let clock = ManualClock::new(0);
        let mut sampler = TraceSampler::new(
            TraceSamplerConfig {
                decision_wait_ms: 60_000,
                slow_threshold_ms: 500,
                healthy_sample_rate: 1.0,
                max_buffered_traces: 2,
                max_spans_per_trace: 10,
            },
            clock,
        )
        .unwrap();

        assert_eq!(
            sampler
                .ingest(make_span(1, 1, "api", "op", 10, false))
                .len(),
            0
        );
        assert_eq!(
            sampler
                .ingest(make_span(2, 1, "api", "op", 10, false))
                .len(),
            0
        );
        // 3º trace força ejeção imediata do trace 1!
        let evicted = sampler.ingest(make_span(3, 1, "api", "op", 10, false));
        assert_eq!(evicted.len(), 1);
        assert_eq!(sampler.buffered_traces(), 2);

        let rest = sampler.flush_all();
        assert_eq!(rest.len(), 2);
        assert_eq!(sampler.buffered_traces(), 0);
    }
}
