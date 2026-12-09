use std::collections::HashMap;

use thiserror::Error;

use crate::model::Severity;

pub const MIN_POLICY_WINDOW_MS: i64 = 100;
pub const MAX_POLICY_SERVICES: usize = 4_096;

#[derive(Debug, Error, PartialEq)]
pub enum PolicyError {
    #[error(
        "window_ms da política '{scope}' deve ser >= {MIN_POLICY_WINDOW_MS} ms, recebido {value}"
    )]
    InvalidWindowMs { scope: String, value: i64 },
    #[error("spike_hard_cap da política '{scope}' deve ser >= 1")]
    InvalidSpikeHardCap { scope: String },
    #[error("spike_multiplier da política '{scope}' deve ser finito e > 1.0, recebido {value}")]
    InvalidSpikeMultiplier { scope: String, value: f64 },
    #[error("nome de serviço em [services.*] não pode ser vazio")]
    EmptyServiceName,
    #[error("número de serviços configurados ({count}) excede o limite de {MAX_POLICY_SERVICES}")]
    TooManyServices { count: usize },
}

/// Modo aplicado aos eventos de baixo sinal (`severity < high_signal_min`) no hot path.
/// O *Flight Recorder* (cold path) continua arquivando 100% dos eventos independentemente do modo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LowSignalMode {
    /// Padrão: 1ª novidade passa intacta e repetições são agregadas em resumos na janela.
    #[default]
    Aggregate,
    /// Passa 100% dos logs sem agregação (ideal para diagnóstico temporário em produção).
    PassThrough,
    /// Descarta logs abaixo de `high_signal_min` no hot path (zero custo no upstream).
    Drop,
}

impl LowSignalMode {
    pub fn parse(raw: &str) -> Option<Self> {
        let norm = raw.trim();
        if norm.eq_ignore_ascii_case("aggregate") {
            Some(Self::Aggregate)
        } else if norm.eq_ignore_ascii_case("passthrough")
            || norm.eq_ignore_ascii_case("pass_through")
            || norm.eq_ignore_ascii_case("pass-through")
        {
            Some(Self::PassThrough)
        } else if norm.eq_ignore_ascii_case("drop") {
            Some(Self::Drop)
        } else {
            None
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aggregate => "aggregate",
            Self::PassThrough => "passthrough",
            Self::Drop => "drop",
        }
    }
}

/// Sobrescritas declarativas de política aplicáveis a um serviço específico.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ServicePolicy {
    pub window_ms: Option<i64>,
    pub spike_hard_cap: Option<u64>,
    pub spike_multiplier: Option<f64>,
    pub high_signal_min: Option<Severity>,
    pub low_signal_mode: Option<LowSignalMode>,
    pub drop_attributes: Vec<String>,
}

/// Política efetiva já resolvida para um serviço (zero alocações no hot path).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ResolvedServicePolicy {
    pub window_ms: i64,
    pub spike_hard_cap: u64,
    pub spike_multiplier: f64,
    pub high_signal_min: Severity,
    pub low_signal_mode: LowSignalMode,
}

/// Conjunto completo de políticas declarativas (`defaults` + sobrescritas por serviço).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PolicySet {
    pub default_window_ms: Option<i64>,
    pub default_spike_hard_cap: Option<u64>,
    pub default_spike_multiplier: Option<f64>,
    pub default_high_signal_min: Option<Severity>,
    pub default_low_signal_mode: Option<LowSignalMode>,
    pub default_drop_attributes: Vec<String>,
    pub services: HashMap<String, ServicePolicy>,
}

impl PolicySet {
    /// Valida todos os campos antes de aplicar a política atomicamente.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.services.len() > MAX_POLICY_SERVICES {
            return Err(PolicyError::TooManyServices {
                count: self.services.len(),
            });
        }
        validate_overrides(
            "defaults",
            self.default_window_ms,
            self.default_spike_hard_cap,
            self.default_spike_multiplier,
        )?;
        for (service, rule) in &self.services {
            if service.trim().is_empty() {
                return Err(PolicyError::EmptyServiceName);
            }
            validate_overrides(
                service,
                rule.window_ms,
                rule.spike_hard_cap,
                rule.spike_multiplier,
            )?;
        }
        Ok(())
    }

    /// Resolve a política efetiva com precedência: `services[service] > defaults > base (CLI)`.
    pub fn resolve(
        &self,
        service: &str,
        base_window_ms: i64,
        base_spike_cap: u64,
        base_spike_multiplier: f64,
    ) -> ResolvedServicePolicy {
        let svc = self.services.get(service);
        ResolvedServicePolicy {
            window_ms: svc
                .and_then(|s| s.window_ms)
                .or(self.default_window_ms)
                .unwrap_or(base_window_ms),
            spike_hard_cap: svc
                .and_then(|s| s.spike_hard_cap)
                .or(self.default_spike_hard_cap)
                .unwrap_or(base_spike_cap),
            spike_multiplier: svc
                .and_then(|s| s.spike_multiplier)
                .or(self.default_spike_multiplier)
                .unwrap_or(base_spike_multiplier),
            high_signal_min: svc
                .and_then(|s| s.high_signal_min)
                .or(self.default_high_signal_min)
                .unwrap_or(Severity::Warn),
            low_signal_mode: svc
                .and_then(|s| s.low_signal_mode)
                .or(self.default_low_signal_mode)
                .unwrap_or(LowSignalMode::Aggregate),
        }
    }

    /// Menor `window_ms` efetivo configurado (garante cadência correta do sweep amortizado).
    pub fn min_window_ms(&self, base_window_ms: i64) -> i64 {
        let mut min_w = self.default_window_ms.unwrap_or(base_window_ms);
        for rule in self.services.values() {
            if let Some(w) = rule.window_ms {
                min_w = min_w.min(w);
            }
        }
        min_w.max(MIN_POLICY_WINDOW_MS)
    }

    /// Verifica rapidamente se existe algum atributo a remover para um serviço (fast path sem alocação).
    pub fn has_drop_attributes_for(&self, service: &str, base_drop_attrs: &[String]) -> bool {
        if !base_drop_attrs.is_empty() || !self.default_drop_attributes.is_empty() {
            return true;
        }
        self.services
            .get(service)
            .is_some_and(|s| !s.drop_attributes.is_empty())
    }

    /// Retorna iterador sobre todos os atributos a remover para um serviço (`base + defaults + service`).
    pub fn drop_attributes_for<'a>(
        &'a self,
        service: &str,
        base_drop_attrs: &'a [String],
    ) -> impl Iterator<Item = &'a str> {
        let svc_attrs = self
            .services
            .get(service)
            .map_or(&[][..], |s| s.drop_attributes.as_slice());
        base_drop_attrs
            .iter()
            .chain(self.default_drop_attributes.iter())
            .chain(svc_attrs.iter())
            .map(String::as_str)
    }

    pub fn service_count(&self) -> usize {
        self.services.len()
    }
}

fn validate_overrides(
    scope: &str,
    window_ms: Option<i64>,
    spike_hard_cap: Option<u64>,
    spike_multiplier: Option<f64>,
) -> Result<(), PolicyError> {
    if let Some(w) = window_ms
        && w < MIN_POLICY_WINDOW_MS
    {
        return Err(PolicyError::InvalidWindowMs {
            scope: scope.to_owned(),
            value: w,
        });
    }
    if let Some(0) = spike_hard_cap {
        return Err(PolicyError::InvalidSpikeHardCap {
            scope: scope.to_owned(),
        });
    }
    if let Some(m) = spike_multiplier
        && (!m.is_finite() || m <= 1.0)
    {
        return Err(PolicyError::InvalidSpikeMultiplier {
            scope: scope.to_owned(),
            value: m,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_precedence_service_over_defaults_over_base() {
        let mut policies = PolicySet {
            default_window_ms: Some(30_000),
            default_spike_hard_cap: Some(400),
            default_high_signal_min: Some(Severity::Warn),
            default_drop_attributes: vec!["docker_labels".to_owned()],
            ..Default::default()
        };
        policies.services.insert(
            "payments".to_owned(),
            ServicePolicy {
                window_ms: Some(5_000),
                spike_hard_cap: Some(2_000),
                low_signal_mode: Some(LowSignalMode::PassThrough),
                drop_attributes: vec!["card_debug".to_owned()],
                ..Default::default()
            },
        );
        policies.validate().unwrap();

        let pay = policies.resolve("payments", 60_000, 500, 6.0);
        assert_eq!(pay.window_ms, 5_000);
        assert_eq!(pay.spike_hard_cap, 2_000);
        assert_eq!(pay.low_signal_mode, LowSignalMode::PassThrough);
        assert_eq!(pay.high_signal_min, Severity::Warn);

        let other = policies.resolve("other-svc", 60_000, 500, 6.0);
        assert_eq!(other.window_ms, 30_000);
        assert_eq!(other.spike_hard_cap, 400);
        assert_eq!(other.low_signal_mode, LowSignalMode::Aggregate);

        assert_eq!(policies.min_window_ms(60_000), 5_000);

        let base = vec!["kubernetes".to_owned()];
        let pay_drops: Vec<&str> = policies.drop_attributes_for("payments", &base).collect();
        assert_eq!(pay_drops, vec!["kubernetes", "docker_labels", "card_debug"]);
    }

    #[test]
    fn rejects_invalid_policy_values_and_empty_service_names() {
        let bad_win = PolicySet {
            default_window_ms: Some(50),
            ..Default::default()
        };
        assert!(matches!(
            bad_win.validate(),
            Err(PolicyError::InvalidWindowMs { .. })
        ));

        let mut bad_svc = PolicySet::default();
        bad_svc
            .services
            .insert("  ".to_owned(), ServicePolicy::default());
        assert_eq!(bad_svc.validate(), Err(PolicyError::EmptyServiceName));

        let mut bad_cap = PolicySet::default();
        bad_cap.services.insert(
            "api".to_owned(),
            ServicePolicy {
                spike_hard_cap: Some(0),
                ..Default::default()
            },
        );
        assert!(matches!(
            bad_cap.validate(),
            Err(PolicyError::InvalidSpikeHardCap { .. })
        ));

        let mut bad_mult = PolicySet::default();
        bad_mult.services.insert(
            "api".to_owned(),
            ServicePolicy {
                spike_multiplier: Some(1.0),
                ..Default::default()
            },
        );
        assert!(matches!(
            bad_mult.validate(),
            Err(PolicyError::InvalidSpikeMultiplier { .. })
        ));
    }

    #[test]
    fn parses_low_signal_modes_case_insensitively() {
        assert_eq!(
            LowSignalMode::parse("aggregate"),
            Some(LowSignalMode::Aggregate)
        );
        assert_eq!(
            LowSignalMode::parse("PassThrough"),
            Some(LowSignalMode::PassThrough)
        );
        assert_eq!(
            LowSignalMode::parse("pass-through"),
            Some(LowSignalMode::PassThrough)
        );
        assert_eq!(LowSignalMode::parse("DROP"), Some(LowSignalMode::Drop));
        assert_eq!(LowSignalMode::parse("invalid"), None);
    }
}
