use std::collections::HashMap;

use thiserror::Error;

use crate::drain::{DrainConfig, DrainEngine, DrainError, TemplateCluster};
use crate::model::{LogEvent, Severity, TemplateId};
use crate::policy::{LowSignalMode, PolicyError, PolicySet};
use crate::ports::{AggregatedSummary, AlertNotifier, Clock, SpikeAlert};
use crate::spike::{SpikeConfig, SpikeDecision, SpikeError, SpikeGuard};

const MIN_WINDOW_MS: i64 = 100;
const OVERFLOW_LABEL: &str = "<OVERFLOW>";

#[derive(Debug, Error, PartialEq)]
pub enum ReducerError {
    #[error(transparent)]
    Drain(#[from] DrainError),
    #[error(transparent)]
    Spike(#[from] SpikeError),
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error("window_ms deve ser >= {MIN_WINDOW_MS} ms, recebido {0}")]
    InvalidWindowMs(i64),
    #[error("max_active_windows deve ser >= 1")]
    InvalidMaxActiveWindows,
}

/// Configuração do motor ativo de redução temporal e proteção contra spikes.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReducerConfig {
    pub drain: DrainConfig,
    pub spike: SpikeConfig,
    /// Duração da janela de agregação de logs repetitivos em milissegundos (padrão: 60s).
    pub window_ms: i64,
    /// Limite rígido de janelas abertas simultaneamente em memória (anti-OOM).
    pub max_active_windows: usize,
}

impl Default for ReducerConfig {
    fn default() -> Self {
        Self {
            drain: DrainConfig::default(),
            spike: SpikeConfig::default(),
            window_ms: 60_000,
            max_active_windows: 10_000,
        }
    }
}

/// Motivo pelo qual um evento passou direto sem ser agregado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassReason {
    HighSignal,
    NovelTemplate,
    SpikeSampled,
    Overflow,
    WindowCapacityExceeded,
    PolicyPassThrough,
}

/// Decisão aplicada a um `LogEvent` individual.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventDecision {
    PassThrough {
        template_id: TemplateId,
        reason: PassReason,
    },
    Aggregated {
        template_id: TemplateId,
    },
    DroppedBySpike {
        template_id: TemplateId,
    },
    DroppedByPolicy {
        template_id: TemplateId,
    },
}

/// Métricas acumuladas pelo `LogReducer`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ReducerStats {
    pub input_events: u64,
    pub input_bytes: u64,
    pub passed_through: u64,
    pub aggregated_events: u64,
    pub emitted_summaries: u64,
    pub dropped_by_spike: u64,
    pub dropped_by_policy: u64,
    pub spike_alerts: u64,
}

impl ReducerStats {
    /// Total de registros efetivamente emitidos (pass-through + resumos agregados).
    pub const fn output_records(&self) -> u64 {
        self.passed_through + self.emitted_summaries
    }
}

#[derive(Debug)]
struct ActiveWindow {
    severity: Severity,
    count: u64,
    total_bytes: u64,
    first_seen_ms: i64,
    last_seen_ms: i64,
    sample_message: String,
}

/// Motor ativo de redução temporal + detecção de novidades + *Spike Circuit Breaker*.
#[derive(Debug)]
pub struct LogReducer<C: Clock> {
    clock: C,
    config: ReducerConfig,
    policies: PolicySet,
    drain: DrainEngine,
    spike_guard: SpikeGuard,
    windows_by_service: HashMap<String, HashMap<TemplateId, ActiveWindow>>,
    active_window_count: usize,
    last_sweep_ms: i64,
    stats: ReducerStats,
}

impl<C: Clock> LogReducer<C> {
    pub fn new(config: ReducerConfig, clock: C) -> Result<Self, ReducerError> {
        Self::with_policies(config, PolicySet::default(), clock)
    }

    pub fn with_policies(
        config: ReducerConfig,
        policies: PolicySet,
        clock: C,
    ) -> Result<Self, ReducerError> {
        if config.window_ms < MIN_WINDOW_MS {
            return Err(ReducerError::InvalidWindowMs(config.window_ms));
        }
        if config.max_active_windows == 0 {
            return Err(ReducerError::InvalidMaxActiveWindows);
        }
        policies.validate()?;
        let drain = DrainEngine::new(config.drain)?;
        let spike_guard = SpikeGuard::new(config.spike)?;
        let initial_ms = clock.now_ms();

        Ok(Self {
            clock,
            config,
            policies,
            drain,
            spike_guard,
            windows_by_service: HashMap::new(),
            active_window_count: 0,
            last_sweep_ms: initial_ms,
            stats: ReducerStats::default(),
        })
    }

    /// Atualiza atomicamente as políticas por serviço (hot-reload) sem perder clusters ou janelas abertas.
    pub fn apply_policies(&mut self, policies: PolicySet) -> Result<(), PolicyError> {
        policies.validate()?;
        self.policies = policies;
        Ok(())
    }

    pub const fn policies(&self) -> &PolicySet {
        &self.policies
    }

    pub const fn clock(&self) -> &C {
        &self.clock
    }

    pub const fn stats(&self) -> &ReducerStats {
        &self.stats
    }

    pub const fn active_windows(&self) -> usize {
        self.active_window_count
    }

    pub fn process<N: AlertNotifier>(
        &mut self,
        event: &LogEvent,
        notifier: &mut N,
    ) -> (EventDecision, Vec<AggregatedSummary>) {
        let now_ms = self.clock.now_ms();
        let bytes = event.raw_bytes as u64;
        self.stats.input_events += 1;
        self.stats.input_bytes += bytes;

        let sweep_cadence = self.policies.min_window_ms(self.config.window_ms);
        let mut flushed = if now_ms.saturating_sub(self.last_sweep_ms) >= sweep_cadence {
            self.flush_expired()
        } else {
            Vec::new()
        };

        let policy = self.policies.resolve(
            &event.service,
            self.config.window_ms,
            self.config.spike.hard_cap_per_bucket,
            self.config.spike.spike_multiplier,
        );

        let matched = self.drain.ingest_message(&event.message);
        if matched.is_overflow {
            self.stats.passed_through += 1;
            return (
                EventDecision::PassThrough {
                    template_id: TemplateId::OVERFLOW,
                    reason: PassReason::Overflow,
                },
                flushed,
            );
        }

        let spike_decision = self.spike_guard.observe_with_overrides(
            &event.service,
            matched.template_id,
            now_ms,
            Some(policy.spike_hard_cap),
            Some(policy.spike_multiplier),
        );

        if let SpikeDecision::Sampled {
            trip: Some(trip_info),
        } = spike_decision
        {
            self.stats.spike_alerts += 1;
            let template = self.render_template(matched.template_id);
            notifier.notify(SpikeAlert {
                service: event.service.clone(),
                template_id: matched.template_id,
                template,
                severity: event.severity,
                count_in_bucket: trip_info.count_in_bucket,
                baseline_ewma: trip_info.baseline_ewma,
                reason: trip_info.reason,
                triggered_at_ms: now_ms,
            });
        }

        if event.severity >= policy.high_signal_min {
            return (
                self.decide_high_signal(matched.template_id, spike_decision),
                flushed,
            );
        }

        match policy.low_signal_mode {
            LowSignalMode::Drop => {
                self.stats.dropped_by_policy += 1;
                return (
                    EventDecision::DroppedByPolicy {
                        template_id: matched.template_id,
                    },
                    flushed,
                );
            }
            LowSignalMode::PassThrough => {
                self.stats.passed_through += 1;
                return (
                    EventDecision::PassThrough {
                        template_id: matched.template_id,
                        reason: PassReason::PolicyPassThrough,
                    },
                    flushed,
                );
            }
            LowSignalMode::Aggregate => {}
        }

        if matched.is_new {
            self.stats.passed_through += 1;
            return (
                EventDecision::PassThrough {
                    template_id: matched.template_id,
                    reason: PassReason::NovelTemplate,
                },
                flushed,
            );
        }

        let decision = self.aggregate_event(
            event,
            matched.template_id,
            now_ms,
            policy.window_ms,
            &mut flushed,
        );
        (decision, flushed)
    }

    /// Emite todas as janelas já expiradas segundo `self.clock.now_ms()` e a janela efetiva de cada serviço.
    pub fn flush_expired(&mut self) -> Vec<AggregatedSummary> {
        let now_ms = self.clock.now_ms();
        self.last_sweep_ms = now_ms;
        let base_window = self.config.window_ms;
        let base_cap = self.config.spike.hard_cap_per_bucket;
        let base_mult = self.config.spike.spike_multiplier;

        let mut expired = Vec::new();
        for (service, templates) in &mut self.windows_by_service {
            let window_ms = self
                .policies
                .resolve(service, base_window, base_cap, base_mult)
                .window_ms;
            let expired_ids: Vec<TemplateId> = templates
                .iter()
                .filter(|(_, w)| now_ms.saturating_sub(w.first_seen_ms) >= window_ms)
                .map(|(&id, _)| id)
                .collect();

            for id in expired_ids {
                if let Some(win) = templates.remove(&id) {
                    self.active_window_count = self.active_window_count.saturating_sub(1);
                    let template = render_cluster(&self.drain, id);
                    expired.push(build_summary(service, id, template, win));
                }
            }
        }
        self.windows_by_service.retain(|_, t| !t.is_empty());

        self.stats.emitted_summaries += expired.len() as u64;
        expired
    }

    /// Drena todas as janelas ativas (usado no shutdown ou fim de stream).
    pub fn flush_all(&mut self) -> Vec<AggregatedSummary> {
        let mut summaries = Vec::with_capacity(self.active_window_count);
        for (service, templates) in self.windows_by_service.drain() {
            for (id, win) in templates {
                let template = render_cluster(&self.drain, id);
                summaries.push(build_summary(&service, id, template, win));
            }
        }
        self.active_window_count = 0;
        self.stats.emitted_summaries += summaries.len() as u64;
        summaries
    }

    fn aggregate_event(
        &mut self,
        event: &LogEvent,
        template_id: TemplateId,
        now_ms: i64,
        window_ms: i64,
        flushed: &mut Vec<AggregatedSummary>,
    ) -> EventDecision {
        let bytes = event.raw_bytes as u64;

        // Se já existe janela para esta chave, atualiza ou fecha se expirada.
        if let Some(templates) = self.windows_by_service.get_mut(&event.service)
            && let Some(existing) = templates.get_mut(&template_id)
        {
            if now_ms.saturating_sub(existing.first_seen_ms) >= window_ms {
                if let Some(old) = templates.remove(&template_id) {
                    self.active_window_count = self.active_window_count.saturating_sub(1);
                    let template = render_cluster(&self.drain, template_id);
                    flushed.push(build_summary(&event.service, template_id, template, old));
                    self.stats.emitted_summaries += 1;
                }
            } else {
                existing.count += 1;
                existing.total_bytes += bytes;
                if now_ms > existing.last_seen_ms {
                    existing.last_seen_ms = now_ms;
                }
                if event.severity > existing.severity {
                    existing.severity = event.severity;
                }
                self.stats.aggregated_events += 1;
                return EventDecision::Aggregated { template_id };
            }
        }

        if self.active_window_count >= self.config.max_active_windows {
            self.stats.passed_through += 1;
            return EventDecision::PassThrough {
                template_id,
                reason: PassReason::WindowCapacityExceeded,
            };
        }

        let templates = self
            .windows_by_service
            .entry(event.service.clone())
            .or_default();
        templates.insert(
            template_id,
            ActiveWindow {
                severity: event.severity,
                count: 1,
                total_bytes: bytes,
                first_seen_ms: now_ms,
                last_seen_ms: now_ms,
                sample_message: event.message.clone(),
            },
        );
        self.active_window_count += 1;
        self.stats.aggregated_events += 1;
        EventDecision::Aggregated { template_id }
    }

    fn decide_high_signal(
        &mut self,
        template_id: TemplateId,
        spike_decision: SpikeDecision,
    ) -> EventDecision {
        match spike_decision {
            SpikeDecision::Allow => {
                self.stats.passed_through += 1;
                EventDecision::PassThrough {
                    template_id,
                    reason: PassReason::HighSignal,
                }
            }
            SpikeDecision::Sampled { .. } => {
                self.stats.passed_through += 1;
                EventDecision::PassThrough {
                    template_id,
                    reason: PassReason::SpikeSampled,
                }
            }
            SpikeDecision::Drop => {
                self.stats.dropped_by_spike += 1;
                EventDecision::DroppedBySpike { template_id }
            }
        }
    }

    fn render_template(&self, id: TemplateId) -> String {
        render_cluster(&self.drain, id)
    }
}

fn render_cluster(drain: &DrainEngine, id: TemplateId) -> String {
    drain
        .cluster(id)
        .map_or_else(|| OVERFLOW_LABEL.to_owned(), TemplateCluster::render)
}

fn build_summary(
    service: &str,
    template_id: TemplateId,
    template: String,
    win: ActiveWindow,
) -> AggregatedSummary {
    AggregatedSummary {
        service: service.to_owned(),
        severity: win.severity,
        template_id,
        template,
        count: win.count,
        total_bytes: win.total_bytes,
        first_seen_ms: win.first_seen_ms,
        last_seen_ms: win.last_seen_ms,
        sample_message: win.sample_message,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Severity;
    use crate::ports::{ManualClock, NoopNotifier, VecNotifier};

    fn make_event(service: &str, severity: Severity, message: &str, raw_bytes: usize) -> LogEvent {
        LogEvent {
            timestamp_ms: None,
            service: service.to_owned(),
            severity,
            message: message.to_owned(),
            raw_bytes,
            attributes: Vec::new(),
        }
    }

    #[test]
    fn rejects_invalid_reducer_configs() {
        assert_eq!(
            LogReducer::new(
                ReducerConfig {
                    window_ms: 10,
                    ..Default::default()
                },
                ManualClock::new(0),
            )
            .unwrap_err(),
            ReducerError::InvalidWindowMs(10)
        );
        assert_eq!(
            LogReducer::new(
                ReducerConfig {
                    max_active_windows: 0,
                    ..Default::default()
                },
                ManualClock::new(0),
            )
            .unwrap_err(),
            ReducerError::InvalidMaxActiveWindows
        );
    }

    #[test]
    fn passes_first_novel_event_aggregates_repeats_and_flushes_on_window_expiry() {
        let clock = ManualClock::new(1_000);
        let mut reducer = LogReducer::new(
            ReducerConfig {
                window_ms: 10_000,
                ..Default::default()
            },
            clock,
        )
        .unwrap();
        let mut notifier = NoopNotifier;

        let ev1 = make_event(
            "ingress",
            Severity::Info,
            "GET /healthz ok latency=2ms",
            120,
        );
        let (d1, flushed1) = reducer.process(&ev1, &mut notifier);
        assert!(matches!(
            d1,
            EventDecision::PassThrough {
                reason: PassReason::NovelTemplate,
                ..
            }
        ));
        assert_eq!(flushed1.len(), 0);

        for i in 1..50 {
            reducer.clock().set_ms(1_000 + i * 100);
            let ev = make_event(
                "ingress",
                Severity::Info,
                &format!("GET /healthz ok latency={i}ms"),
                120,
            );
            let (decision, flushed) = reducer.process(&ev, &mut notifier);
            assert!(matches!(decision, EventDecision::Aggregated { .. }));
            assert_eq!(flushed.len(), 0);
        }
        assert_eq!(reducer.active_windows(), 1);

        reducer.clock().set_ms(12_000);
        let summaries = reducer.flush_expired();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].service, "ingress");
        assert_eq!(summaries[0].count, 49);
        assert_eq!(summaries[0].total_bytes, 49 * 120);
        assert_eq!(summaries[0].first_seen_ms, 1_100);
        assert_eq!(summaries[0].last_seen_ms, 5_900);
        assert_eq!(summaries[0].template, "GET /healthz ok latency=<NUM>");
        assert_eq!(reducer.active_windows(), 0);

        assert_eq!(reducer.stats().input_events, 50);
        assert_eq!(reducer.stats().passed_through, 1);
        assert_eq!(reducer.stats().aggregated_events, 49);
        assert_eq!(reducer.stats().emitted_summaries, 1);
        assert_eq!(reducer.stats().output_records(), 2);
    }

    #[test]
    fn preserves_high_signal_errors_until_spike_breaker_trips() {
        let clock = ManualClock::new(10_000);
        let mut reducer = LogReducer::new(
            ReducerConfig {
                spike: SpikeConfig {
                    bucket_ms: 10_000,
                    hard_cap_per_bucket: 5,
                    ..Default::default()
                },
                ..Default::default()
            },
            clock,
        )
        .unwrap();
        let mut notifier = VecNotifier::default();

        for i in 0..5 {
            let ev = make_event(
                "payments-api",
                Severity::Error,
                &format!("Upstream timeout attempt={i}"),
                200,
            );
            let (decision, _) = reducer.process(&ev, &mut notifier);
            assert!(matches!(
                decision,
                EventDecision::PassThrough {
                    reason: PassReason::HighSignal,
                    ..
                }
            ));
        }
        assert_eq!(notifier.alerts().len(), 0);

        for i in 5..100 {
            let ev = make_event(
                "payments-api",
                Severity::Error,
                &format!("Upstream timeout attempt={i}"),
                200,
            );
            let _ = reducer.process(&ev, &mut notifier);
        }

        assert_eq!(notifier.alerts().len(), 1);
        assert_eq!(notifier.alerts()[0].service, "payments-api");
        assert_eq!(
            notifier.alerts()[0].template,
            "Upstream timeout attempt=<NUM>"
        );
        assert_eq!(reducer.stats().passed_through, 12);
        assert_eq!(reducer.stats().dropped_by_spike, 88);
        assert_eq!(reducer.stats().spike_alerts, 1);
    }

    #[test]
    fn respects_max_active_windows_and_flushes_all_on_shutdown() {
        let clock = ManualClock::new(0);
        let mut reducer = LogReducer::new(
            ReducerConfig {
                max_active_windows: 1,
                window_ms: 60_000,
                ..Default::default()
            },
            clock,
        )
        .unwrap();
        let mut notifier = NoopNotifier;

        let ev_a = make_event("svc-a", Severity::Info, "alpha job ok", 100);
        let ev_b = make_event("svc-b", Severity::Info, "beta cache refreshed now", 100);

        let _ = reducer.process(&ev_a, &mut notifier);
        let _ = reducer.process(&ev_b, &mut notifier);

        let (da, _) = reducer.process(&ev_a, &mut notifier);
        assert!(matches!(da, EventDecision::Aggregated { .. }));
        assert_eq!(reducer.active_windows(), 1);

        let (db, _) = reducer.process(&ev_b, &mut notifier);
        assert!(matches!(
            db,
            EventDecision::PassThrough {
                reason: PassReason::WindowCapacityExceeded,
                ..
            }
        ));
        assert_eq!(reducer.active_windows(), 1);

        let drained = reducer.flush_all();
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].service, "svc-a");
        assert_eq!(reducer.active_windows(), 0);
    }

    #[test]
    fn keeps_spiking_info_logs_aggregated_without_inflating_pass_through() {
        let clock = ManualClock::new(10_000);
        let mut reducer = LogReducer::new(
            ReducerConfig {
                window_ms: 60_000,
                spike: SpikeConfig {
                    bucket_ms: 10_000,
                    hard_cap_per_bucket: 5,
                    alert_cooldown_ms: 60_000,
                    ..Default::default()
                },
                ..Default::default()
            },
            clock,
        )
        .unwrap();
        let mut notifier = VecNotifier::default();

        // 100 healthchecks INFO no mesmo bucket (muito acima do hard_cap=5)
        for i in 0..100 {
            let ev = make_event(
                "ingress",
                Severity::Info,
                &format!("GET /healthz ok latency={i}ms"),
                120,
            );
            let _ = reducer.process(&ev, &mut notifier);
        }

        // Apenas a 1ª novidade passou direto; os outros 99 ficam agregados em 1 resumo (sem inflar saída!)
        assert_eq!(reducer.stats().passed_through, 1);
        assert_eq!(reducer.stats().aggregated_events, 99);
        assert_eq!(reducer.stats().dropped_by_spike, 0);
        // E o alerta de anomalia ainda é emitido respeitando cooldown
        assert_eq!(notifier.alerts().len(), 1);

        let summaries = reducer.flush_all();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].count, 99);
    }

    #[test]
    fn applies_per_service_policies_and_hot_reloads_atomically_without_losing_state() {
        use crate::policy::ServicePolicy;

        let clock = ManualClock::new(1_000);
        let mut policies = PolicySet::default();
        policies.services.insert(
            "payments".to_owned(),
            ServicePolicy {
                low_signal_mode: Some(LowSignalMode::PassThrough),
                spike_hard_cap: Some(50),
                ..Default::default()
            },
        );
        policies.services.insert(
            "noisy-cron".to_owned(),
            ServicePolicy {
                low_signal_mode: Some(LowSignalMode::Drop),
                high_signal_min: Some(Severity::Warn),
                ..Default::default()
            },
        );
        policies.services.insert(
            "fast-svc".to_owned(),
            ServicePolicy {
                window_ms: Some(1_000),
                ..Default::default()
            },
        );

        let mut reducer = LogReducer::with_policies(
            ReducerConfig {
                window_ms: 60_000,
                ..Default::default()
            },
            policies,
            clock,
        )
        .unwrap();
        let mut notifier = VecNotifier::default();

        // 1. payments em PassThrough: 5 INFO repetitivos passam 100% intactos
        for i in 0..5 {
            let ev = make_event("payments", Severity::Info, &format!("charge id={i}"), 100);
            let (dec, _) = reducer.process(&ev, &mut notifier);
            assert!(matches!(
                dec,
                EventDecision::PassThrough {
                    reason: PassReason::PolicyPassThrough,
                    ..
                }
            ));
        }

        // 2. noisy-cron em Drop: INFO é descartado, mas WARN continua passando (high_signal_min=WARN)
        let info_cron = make_event("noisy-cron", Severity::Info, "heartbeat ok", 80);
        assert!(matches!(
            reducer.process(&info_cron, &mut notifier).0,
            EventDecision::DroppedByPolicy { .. }
        ));
        let warn_cron = make_event("noisy-cron", Severity::Warn, "cron slow", 80);
        assert!(matches!(
            reducer.process(&warn_cron, &mut notifier).0,
            EventDecision::PassThrough {
                reason: PassReason::HighSignal,
                ..
            }
        ));
        assert_eq!(reducer.stats().dropped_by_policy, 1);

        // 3. fast-svc tem window_ms=1000 enquanto padrão é 60000 -> expira sozinho em t=2500
        let f1 = make_event("fast-svc", Severity::Info, "tick val=1", 60);
        let f2 = make_event("fast-svc", Severity::Info, "tick val=2", 60);
        let _ = reducer.process(&f1, &mut notifier); // novidade
        let _ = reducer.process(&f2, &mut notifier); // abre janela em t=1000
        reducer.clock().set_ms(2_500);
        let expired = reducer.flush_expired();
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].service, "fast-svc");

        // 4. Hot-reload inválido deve falhar e preservar a política anterior intacta
        let invalid = PolicySet {
            default_window_ms: Some(10),
            ..Default::default()
        };
        assert!(reducer.apply_policies(invalid).is_err());
        assert!(matches!(
            reducer.process(&info_cron, &mut notifier).0,
            EventDecision::DroppedByPolicy { .. }
        ));

        // 5. Hot-reload válido muda `noisy-cron` de Drop -> PassThrough em voo!
        let mut updated = PolicySet::default();
        updated.services.insert(
            "noisy-cron".to_owned(),
            ServicePolicy {
                low_signal_mode: Some(LowSignalMode::PassThrough),
                ..Default::default()
            },
        );
        reducer.apply_policies(updated).unwrap();
        assert!(matches!(
            reducer.process(&info_cron, &mut notifier).0,
            EventDecision::PassThrough {
                reason: PassReason::PolicyPassThrough,
                ..
            }
        ));
    }
}
