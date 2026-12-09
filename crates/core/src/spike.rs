use std::collections::HashMap;

use thiserror::Error;

use crate::model::TemplateId;
use crate::ports::SpikeReason;

const MIN_BUCKET_MS: i64 = 100;

#[derive(Debug, Error, PartialEq)]
pub enum SpikeError {
    #[error("bucket_ms deve ser >= {MIN_BUCKET_MS} ms, recebido {0}")]
    InvalidBucketMs(i64),
    #[error("hard_cap_per_bucket deve ser >= 1")]
    InvalidHardCap,
    #[error("ewma_alpha deve estar em (0.0, 1.0], recebido {0}")]
    InvalidAlpha(f64),
    #[error("spike_multiplier deve ser finito e > 1.0, recebido {0}")]
    InvalidMultiplier(f64),
    #[error("max_tracked_keys deve ser >= 1")]
    InvalidMaxTrackedKeys,
    #[error("alert_cooldown_ms deve ser >= 0, recebido {0}")]
    InvalidAlertCooldownMs(i64),
}

/// Configuração do *Spike Circuit Breaker* por `(service, TemplateId)`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpikeConfig {
    /// Duração de cada bucket de contagem em milissegundos (padrão: 10s).
    pub bucket_ms: i64,
    /// Teto absoluto de eventos por bucket antes de disparar o circuit breaker.
    pub hard_cap_per_bucket: u64,
    /// Fator de suavização da média móvel exponencial (EWMA) em `(0.0, 1.0]`.
    pub ewma_alpha: f64,
    /// Quantidade mínima de buckets observados antes de ativar detecção adaptativa por EWMA.
    pub warmup_buckets: u64,
    /// Multiplicador sobre a baseline EWMA para considerar um spike anômalo.
    pub spike_multiplier: f64,
    /// Piso mínimo de eventos no bucket para disparar por multiplicador EWMA (evita ruído baixo).
    pub min_spike_count: u64,
    /// Limite rígido de chaves `(service, TemplateId)` monitoradas em memória (anti-OOM).
    pub max_tracked_keys: usize,
    /// Intervalo mínimo entre alertas consecutivos para a mesma chave (evita *alert storm*).
    pub alert_cooldown_ms: i64,
}

impl Default for SpikeConfig {
    fn default() -> Self {
        Self {
            bucket_ms: 10_000,
            hard_cap_per_bucket: 500,
            ewma_alpha: 0.3,
            warmup_buckets: 3,
            spike_multiplier: 6.0,
            min_spike_count: 50,
            max_tracked_keys: 10_000,
            alert_cooldown_ms: 300_000,
        }
    }
}

impl SpikeConfig {
    pub fn validate(&self) -> Result<(), SpikeError> {
        if self.bucket_ms < MIN_BUCKET_MS {
            return Err(SpikeError::InvalidBucketMs(self.bucket_ms));
        }
        if self.hard_cap_per_bucket == 0 {
            return Err(SpikeError::InvalidHardCap);
        }
        if !self.ewma_alpha.is_finite() || self.ewma_alpha <= 0.0 || self.ewma_alpha > 1.0 {
            return Err(SpikeError::InvalidAlpha(self.ewma_alpha));
        }
        if !self.spike_multiplier.is_finite() || self.spike_multiplier <= 1.0 {
            return Err(SpikeError::InvalidMultiplier(self.spike_multiplier));
        }
        if self.max_tracked_keys == 0 {
            return Err(SpikeError::InvalidMaxTrackedKeys);
        }
        if self.alert_cooldown_ms < 0 {
            return Err(SpikeError::InvalidAlertCooldownMs(self.alert_cooldown_ms));
        }
        Ok(())
    }
}

/// Evento de disparo retornado exatamente uma vez quando o circuit breaker abre no bucket.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpikeTrip {
    pub count_in_bucket: u64,
    pub baseline_ewma: f64,
    pub reason: SpikeReason,
}

/// Decisão do `SpikeGuard` para um evento individual.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SpikeDecision {
    /// Tráfego normal: segue fluxo normal do pipeline.
    Allow,
    /// Em spike, mas selecionado pela amostragem logarítmica (`1, 2, 4, 8, 16...`).
    Sampled { trip: Option<SpikeTrip> },
    /// Em spike e descartado pela amostragem logarítmica.
    Drop,
}

#[derive(Debug)]
struct KeyWindowState {
    bucket_id: i64,
    count_in_bucket: u64,
    excess_in_bucket: u64,
    tripped_in_bucket: bool,
    completed_buckets: u64,
    ewma: f64,
    last_alert_ms: Option<i64>,
}

impl KeyWindowState {
    const fn new(bucket_id: i64) -> Self {
        Self {
            bucket_id,
            count_in_bucket: 0,
            excess_in_bucket: 0,
            tripped_in_bucket: false,
            completed_buckets: 0,
            ewma: 0.0,
            last_alert_ms: None,
        }
    }

    fn rollover_if_needed(&mut self, next_bucket: i64, alpha: f64) {
        if next_bucket <= self.bucket_id {
            return;
        }
        // Não atualiza a EWMA com buckets em spike para evitar envenenamento da baseline.
        if !self.tripped_in_bucket {
            let sample = self.count_in_bucket as f64;
            if self.completed_buckets == 0 {
                self.ewma = sample;
            } else {
                self.ewma = alpha * sample + (1.0 - alpha) * self.ewma;
            }
            self.completed_buckets += 1;
        }
        self.bucket_id = next_bucket;
        self.count_in_bucket = 0;
        self.excess_in_bucket = 0;
        self.tripped_in_bucket = false;
    }
}

/// Detector adaptativo de spikes com EWMA, teto absoluto e amostragem logarítmica.
#[derive(Debug)]
pub struct SpikeGuard {
    config: SpikeConfig,
    /// Mapa em dois níveis evita alocar `String` para `service` no hot path.
    by_service: HashMap<String, HashMap<TemplateId, KeyWindowState>>,
    total_keys: usize,
}

impl SpikeGuard {
    pub fn new(config: SpikeConfig) -> Result<Self, SpikeError> {
        config.validate()?;
        Ok(Self {
            config,
            by_service: HashMap::new(),
            total_keys: 0,
        })
    }

    pub fn observe(
        &mut self,
        service: &str,
        template_id: TemplateId,
        now_ms: i64,
    ) -> SpikeDecision {
        self.observe_with_overrides(service, template_id, now_ms, None, None)
    }

    /// Observa um evento permitindo sobrescrever `hard_cap` e `spike_multiplier` por serviço.
    pub fn observe_with_overrides(
        &mut self,
        service: &str,
        template_id: TemplateId,
        now_ms: i64,
        hard_cap_override: Option<u64>,
        multiplier_override: Option<f64>,
    ) -> SpikeDecision {
        let mut config = self.config;
        if let Some(cap) = hard_cap_override.filter(|&c| c > 0) {
            config.hard_cap_per_bucket = cap;
        }
        if let Some(mult) = multiplier_override.filter(|m| m.is_finite() && *m > 1.0) {
            config.spike_multiplier = mult;
        }
        let bucket_id = now_ms.div_euclid(config.bucket_ms);
        let Some(state) = self.get_or_insert_state(service, template_id, bucket_id) else {
            return SpikeDecision::Allow;
        };

        state.rollover_if_needed(bucket_id, config.ewma_alpha);
        state.count_in_bucket += 1;

        if state.tripped_in_bucket {
            state.excess_in_bucket += 1;
            return if state.excess_in_bucket.is_power_of_two() {
                SpikeDecision::Sampled { trip: None }
            } else {
                SpikeDecision::Drop
            };
        }

        if let Some(reason) = detect_spike(state, &config) {
            state.tripped_in_bucket = true;
            state.excess_in_bucket = 1;
            let should_alert = state
                .last_alert_ms
                .is_none_or(|prev| now_ms.saturating_sub(prev) >= config.alert_cooldown_ms);
            let trip = if should_alert {
                state.last_alert_ms = Some(now_ms);
                Some(SpikeTrip {
                    count_in_bucket: state.count_in_bucket,
                    baseline_ewma: state.ewma,
                    reason,
                })
            } else {
                None
            };
            return SpikeDecision::Sampled { trip };
        }

        SpikeDecision::Allow
    }

    pub const fn tracked_keys(&self) -> usize {
        self.total_keys
    }

    fn get_or_insert_state(
        &mut self,
        service: &str,
        template_id: TemplateId,
        bucket_id: i64,
    ) -> Option<&mut KeyWindowState> {
        let exists = self
            .by_service
            .get(service)
            .is_some_and(|templates| templates.contains_key(&template_id));

        if !exists {
            if self.total_keys >= self.config.max_tracked_keys {
                return None;
            }
            self.total_keys += 1;
            if !self.by_service.contains_key(service) {
                self.by_service.insert(service.to_owned(), HashMap::new());
            }
        }

        let templates = self.by_service.get_mut(service)?;
        Some(
            templates
                .entry(template_id)
                .or_insert_with(|| KeyWindowState::new(bucket_id)),
        )
    }
}

fn detect_spike(state: &KeyWindowState, config: &SpikeConfig) -> Option<SpikeReason> {
    if state.count_in_bucket > config.hard_cap_per_bucket {
        return Some(SpikeReason::HardCapExceeded {
            cap: config.hard_cap_per_bucket,
        });
    }

    let ewma_ready = state.completed_buckets >= config.warmup_buckets
        && state.count_in_bucket >= config.min_spike_count
        && state.ewma > 0.0;

    if ewma_ready && (state.count_in_bucket as f64) > state.ewma * config.spike_multiplier {
        return Some(SpikeReason::AnomalyMultiplier {
            multiplier: config.spike_multiplier,
        });
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_spike_configs() {
        assert_eq!(
            SpikeGuard::new(SpikeConfig {
                bucket_ms: 50,
                ..Default::default()
            })
            .unwrap_err(),
            SpikeError::InvalidBucketMs(50)
        );
        assert_eq!(
            SpikeGuard::new(SpikeConfig {
                hard_cap_per_bucket: 0,
                ..Default::default()
            })
            .unwrap_err(),
            SpikeError::InvalidHardCap
        );
        assert_eq!(
            SpikeGuard::new(SpikeConfig {
                ewma_alpha: 0.0,
                ..Default::default()
            })
            .unwrap_err(),
            SpikeError::InvalidAlpha(0.0)
        );
        assert_eq!(
            SpikeGuard::new(SpikeConfig {
                spike_multiplier: 1.0,
                ..Default::default()
            })
            .unwrap_err(),
            SpikeError::InvalidMultiplier(1.0)
        );
        assert_eq!(
            SpikeGuard::new(SpikeConfig {
                max_tracked_keys: 0,
                ..Default::default()
            })
            .unwrap_err(),
            SpikeError::InvalidMaxTrackedKeys
        );
        assert_eq!(
            SpikeGuard::new(SpikeConfig {
                alert_cooldown_ms: -1,
                ..Default::default()
            })
            .unwrap_err(),
            SpikeError::InvalidAlertCooldownMs(-1)
        );
    }

    #[test]
    fn trips_on_hard_cap_applies_logarithmic_sampling_and_emits_single_alert_per_bucket() {
        let mut guard = SpikeGuard::new(SpikeConfig {
            bucket_ms: 10_000,
            hard_cap_per_bucket: 5,
            ..Default::default()
        })
        .unwrap();

        let id = TemplateId(1);
        for _ in 0..5 {
            assert_eq!(guard.observe("api", id, 10_000), SpikeDecision::Allow);
        }

        let d6 = guard.observe("api", id, 10_100);
        assert!(matches!(
            d6,
            SpikeDecision::Sampled {
                trip: Some(SpikeTrip {
                    count_in_bucket: 6,
                    reason: SpikeReason::HardCapExceeded { cap: 5 },
                    ..
                })
            }
        ));

        assert_eq!(
            guard.observe("api", id, 10_200),
            SpikeDecision::Sampled { trip: None }
        );
        assert_eq!(guard.observe("api", id, 10_300), SpikeDecision::Drop);
        assert_eq!(
            guard.observe("api", id, 10_400),
            SpikeDecision::Sampled { trip: None }
        );
        for ms in [10_500, 10_600, 10_700] {
            assert_eq!(guard.observe("api", id, ms), SpikeDecision::Drop);
        }
        assert_eq!(
            guard.observe("api", id, 10_800),
            SpikeDecision::Sampled { trip: None }
        );
    }

    #[test]
    fn trips_on_ewma_anomaly_after_warmup_and_recovers_without_poisoning_baseline() {
        let mut guard = SpikeGuard::new(SpikeConfig {
            bucket_ms: 10_000,
            hard_cap_per_bucket: 10_000,
            ewma_alpha: 0.5,
            warmup_buckets: 3,
            spike_multiplier: 5.0,
            min_spike_count: 30,
            max_tracked_keys: 100,
            alert_cooldown_ms: 0,
        })
        .unwrap();

        let id = TemplateId(2);
        for bucket in 0..3 {
            let ts = bucket * 10_000;
            for _ in 0..5 {
                assert_eq!(guard.observe("worker", id, ts), SpikeDecision::Allow);
            }
        }

        let mut tripped_reason = None;
        let mut dropped = 0_u64;
        for i in 0..40 {
            let decision = guard.observe("worker", id, 30_000 + i * 10);
            match decision {
                SpikeDecision::Sampled { trip: Some(t) } => tripped_reason = Some(t.reason),
                SpikeDecision::Drop => dropped += 1,
                SpikeDecision::Allow | SpikeDecision::Sampled { trip: None } => {}
            }
        }
        assert_eq!(
            tripped_reason,
            Some(SpikeReason::AnomalyMultiplier { multiplier: 5.0 })
        );
        assert!(dropped > 0);

        for _ in 0..5 {
            assert_eq!(guard.observe("worker", id, 40_000), SpikeDecision::Allow);
        }

        let mut tripped_again = false;
        for i in 0..35 {
            if matches!(
                guard.observe("worker", id, 50_000 + i * 10),
                SpikeDecision::Sampled { trip: Some(_) }
            ) {
                tripped_again = true;
            }
        }
        assert!(tripped_again);
    }

    #[test]
    fn enforces_max_tracked_keys_memory_bound() {
        let mut guard = SpikeGuard::new(SpikeConfig {
            max_tracked_keys: 2,
            ..Default::default()
        })
        .unwrap();

        for i in 1..=5 {
            let _ = guard.observe("svc", TemplateId(i), 1_000);
        }
        assert_eq!(guard.tracked_keys(), 2);
    }

    #[test]
    fn suppresses_duplicate_alerts_during_cooldown_while_still_sampling() {
        let mut guard = SpikeGuard::new(SpikeConfig {
            bucket_ms: 10_000,
            hard_cap_per_bucket: 3,
            alert_cooldown_ms: 60_000,
            ..Default::default()
        })
        .unwrap();

        let id = TemplateId(7);
        // Bucket 1 (t=10s): 10 eventos -> dispara 1 alerta e descarta excedentes
        let mut alerts_b1 = 0;
        let mut drops_b1 = 0;
        for i in 0..10 {
            match guard.observe("api", id, 10_000 + i * 10) {
                SpikeDecision::Sampled { trip: Some(_) } => alerts_b1 += 1,
                SpikeDecision::Drop => drops_b1 += 1,
                _ => {}
            }
        }
        assert_eq!(alerts_b1, 1);
        assert!(drops_b1 > 0);

        // Bucket 2 (t=20s, dentro do cooldown de 60s): ainda amostra/descarta, mas 0 novos alertas
        let mut alerts_b2 = 0;
        let mut drops_b2 = 0;
        for i in 0..10 {
            match guard.observe("api", id, 20_000 + i * 10) {
                SpikeDecision::Sampled { trip: Some(_) } => alerts_b2 += 1,
                SpikeDecision::Drop => drops_b2 += 1,
                _ => {}
            }
        }
        assert_eq!(alerts_b2, 0);
        assert!(drops_b2 > 0);

        // Bucket 8 (t=80s, após cooldown de 60s): pode emitir alerta novamente
        let mut alerts_b8 = 0;
        for i in 0..10 {
            if matches!(
                guard.observe("api", id, 80_000 + i * 10),
                SpikeDecision::Sampled { trip: Some(_) }
            ) {
                alerts_b8 += 1;
            }
        }
        assert_eq!(alerts_b8, 1);
    }

    #[test]
    fn honors_per_service_hard_cap_overrides_independently() {
        let mut guard = SpikeGuard::new(SpikeConfig {
            bucket_ms: 10_000,
            hard_cap_per_bucket: 100,
            ..Default::default()
        })
        .unwrap();

        let id = TemplateId(3);
        // svc-strict com hard_cap=2 dispara no 3º evento
        assert_eq!(
            guard.observe_with_overrides("svc-strict", id, 10_000, Some(2), None),
            SpikeDecision::Allow
        );
        assert_eq!(
            guard.observe_with_overrides("svc-strict", id, 10_010, Some(2), None),
            SpikeDecision::Allow
        );
        assert!(matches!(
            guard.observe_with_overrides("svc-strict", id, 10_020, Some(2), None),
            SpikeDecision::Sampled { trip: Some(_) }
        ));

        // svc-relaxed com hard_cap=10 continua Allow no 3º evento
        for i in 0..5 {
            assert_eq!(
                guard.observe_with_overrides("svc-relaxed", id, 10_000 + i * 10, Some(10), None),
                SpikeDecision::Allow
            );
        }
    }
}
