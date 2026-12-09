use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::model::{Severity, TemplateId};

/// Abstração de relógio em milissegundos (permite testes 100% determinísticos sem `sleep`).
pub trait Clock {
    fn now_ms(&self) -> i64;
}

/// Relógio real baseado no `SystemTime` do sistema operacional.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
    }
}

/// Relógio controlável via `AtomicI64` (`Send + Sync`) para testes e replay por event-time.
#[derive(Debug)]
pub struct ManualClock {
    now_ms: AtomicI64,
}

impl ManualClock {
    pub const fn new(initial_ms: i64) -> Self {
        Self {
            now_ms: AtomicI64::new(initial_ms),
        }
    }

    pub fn set_ms(&self, ms: i64) {
        self.now_ms.store(ms, Ordering::Relaxed);
    }

    /// Avança o relógio apenas se `ts_ms` for maior que o valor atual (event-time monotônico).
    pub fn advance_to(&self, ts_ms: i64) {
        self.now_ms.fetch_max(ts_ms, Ordering::Relaxed);
    }

    pub fn advance_by(&self, delta_ms: i64) {
        self.now_ms.fetch_add(delta_ms, Ordering::Relaxed);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> i64 {
        self.now_ms.load(Ordering::Relaxed)
    }
}

/// Motivo do disparo do *Spike Circuit Breaker*.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SpikeReason {
    HardCapExceeded { cap: u64 },
    AnomalyMultiplier { multiplier: f64 },
}

/// Alerta emitido quando um `(service, template_id)` entra em spike de volume.
#[derive(Debug, Clone, PartialEq)]
pub struct SpikeAlert {
    pub service: String,
    pub template_id: TemplateId,
    pub template: String,
    pub severity: Severity,
    pub count_in_bucket: u64,
    pub baseline_ewma: f64,
    pub reason: SpikeReason,
    pub triggered_at_ms: i64,
}

/// Resumo agregado emitido ao fechar uma janela temporal para eventos repetitivos.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AggregatedSummary {
    pub service: String,
    pub severity: Severity,
    pub template_id: TemplateId,
    pub template: String,
    pub count: u64,
    pub total_bytes: u64,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
    pub sample_message: String,
}

/// Porta de saída para alertas de spike (Slack, Discord, stderr, memória).
pub trait AlertNotifier {
    fn notify(&mut self, alert: SpikeAlert);
}

/// Notificador silencioso (padrão quando alertas estão desabilitados).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopNotifier;

impl AlertNotifier for NoopNotifier {
    fn notify(&mut self, _alert: SpikeAlert) {}
}

/// Coletor de alertas em memória (útil para testes e relatórios CLI).
#[derive(Debug, Default)]
pub struct VecNotifier {
    alerts: Vec<SpikeAlert>,
}

impl VecNotifier {
    pub fn alerts(&self) -> &[SpikeAlert] {
        &self.alerts
    }
}

impl AlertNotifier for VecNotifier {
    fn notify(&mut self, alert: SpikeAlert) {
        self.alerts.push(alert);
    }
}

/// Porta de saída para emissão de resumos agregados quando janelas expiram.
pub trait SummarySink {
    type Error;

    fn emit_summary(&mut self, summary: AggregatedSummary) -> Result<(), Self::Error>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_clock_advances_monotonically_and_deterministically() {
        let clock = ManualClock::new(1_000);
        assert_eq!(clock.now_ms(), 1_000);

        clock.advance_by(500);
        assert_eq!(clock.now_ms(), 1_500);

        // Evento fora de ordem no passado não retrocede o relógio monotônico
        clock.advance_to(1_200);
        assert_eq!(clock.now_ms(), 1_500);

        clock.advance_to(2_500);
        assert_eq!(clock.now_ms(), 2_500);

        clock.set_ms(100);
        assert_eq!(clock.now_ms(), 100);
    }

    #[test]
    fn system_clock_returns_positive_unix_epoch_ms() {
        let clock = SystemClock;
        assert!(clock.now_ms() > 1_700_000_000_000);
    }

    #[test]
    fn vec_notifier_collects_alerts() {
        let mut notifier = VecNotifier::default();
        notifier.notify(SpikeAlert {
            service: "checkout-api".to_owned(),
            template_id: TemplateId(1),
            template: "Order <UUID> failed".to_owned(),
            severity: Severity::Error,
            count_in_bucket: 501,
            baseline_ewma: 10.0,
            reason: SpikeReason::HardCapExceeded { cap: 500 },
            triggered_at_ms: 10_000,
        });
        assert_eq!(notifier.alerts().len(), 1);
        assert_eq!(notifier.alerts()[0].service, "checkout-api");
    }
}
