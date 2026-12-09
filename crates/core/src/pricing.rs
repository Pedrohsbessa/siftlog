use std::fmt;

use thiserror::Error;

/// Unidade decimal de gigabyte usada na cobrança de provedores cloud (10^9 bytes).
pub const BYTES_PER_GB: f64 = 1_000_000_000.0;
pub const EVENTS_PER_MILLION: f64 = 1_000_000.0;

#[derive(Debug, Error, PartialEq)]
pub enum PricingError {
    #[error("preço por GB deve ser finito e >= 0, recebido {0}")]
    InvalidPerGbRate(f64),
    #[error("preço por milhão de eventos deve ser finito e >= 0, recebido {0}")]
    InvalidPerMillionEventsRate(f64),
}

/// Provedor de observabilidade com perfil de cobrança pré-configurado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Vendor {
    Datadog,
    CloudWatch,
    NewRelic,
    GrafanaCloud,
}

impl fmt::Display for Vendor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Datadog => f.write_str("Datadog"),
            Self::CloudWatch => f.write_str("AWS CloudWatch"),
            Self::NewRelic => f.write_str("New Relic"),
            Self::GrafanaCloud => f.write_str("Grafana Cloud"),
        }
    }
}

/// Modelo tarifário usado para estimar custo em USD.
#[derive(Debug, Clone, PartialEq)]
pub struct PricingProfile {
    pub label: String,
    pub per_gb_usd: f64,
    pub per_million_events_usd: f64,
}

impl PricingProfile {
    pub fn for_vendor(vendor: Vendor) -> Self {
        match vendor {
            Vendor::Datadog => Self {
                label: vendor.to_string(),
                per_gb_usd: 0.10,
                per_million_events_usd: 1.70,
            },
            Vendor::CloudWatch | Vendor::GrafanaCloud => Self {
                label: vendor.to_string(),
                per_gb_usd: 0.50,
                per_million_events_usd: 0.0,
            },
            Vendor::NewRelic => Self {
                label: vendor.to_string(),
                per_gb_usd: 0.35,
                per_million_events_usd: 0.0,
            },
        }
    }

    pub fn custom(
        label: impl Into<String>,
        per_gb_usd: f64,
        per_million_events_usd: f64,
    ) -> Result<Self, PricingError> {
        if !per_gb_usd.is_finite() || per_gb_usd < 0.0 {
            return Err(PricingError::InvalidPerGbRate(per_gb_usd));
        }
        if !per_million_events_usd.is_finite() || per_million_events_usd < 0.0 {
            return Err(PricingError::InvalidPerMillionEventsRate(
                per_million_events_usd,
            ));
        }
        Ok(Self {
            label: label.into(),
            per_gb_usd,
            per_million_events_usd,
        })
    }

    /// Estima custo em USD para um volume de bytes e quantidade de eventos.
    pub fn estimate_usd(&self, total_bytes: u64, total_events: u64) -> f64 {
        let gb = (total_bytes as f64) / BYTES_PER_GB;
        let million_events = (total_events as f64) / EVENTS_PER_MILLION;
        gb * self.per_gb_usd + million_events * self.per_million_events_usd
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vendor_profiles_expose_expected_rates() {
        let dd = PricingProfile::for_vendor(Vendor::Datadog);
        assert_eq!(dd.label, "Datadog");
        assert!((dd.per_gb_usd - 0.10).abs() < f64::EPSILON);
        assert!((dd.per_million_events_usd - 1.70).abs() < f64::EPSILON);

        let cw = PricingProfile::for_vendor(Vendor::CloudWatch);
        assert_eq!(cw.label, "AWS CloudWatch");
        assert!((cw.per_gb_usd - 0.50).abs() < f64::EPSILON);
        assert!((cw.per_million_events_usd - 0.0).abs() < f64::EPSILON);

        let nr = PricingProfile::for_vendor(Vendor::NewRelic);
        assert!((nr.per_gb_usd - 0.35).abs() < f64::EPSILON);

        let gc = PricingProfile::for_vendor(Vendor::GrafanaCloud);
        assert!((gc.per_gb_usd - 0.50).abs() < f64::EPSILON);
    }

    #[test]
    fn custom_profile_rejects_negative_or_non_finite_rates() {
        assert_eq!(
            PricingProfile::custom("bad", -0.1, 0.0).unwrap_err(),
            PricingError::InvalidPerGbRate(-0.1)
        );
        assert!(matches!(
            PricingProfile::custom("bad", f64::NAN, 0.0),
            Err(PricingError::InvalidPerGbRate(v)) if v.is_nan()
        ));
        assert_eq!(
            PricingProfile::custom("bad", 0.5, -1.0).unwrap_err(),
            PricingError::InvalidPerMillionEventsRate(-1.0)
        );
    }

    #[test]
    fn estimates_cost_for_bytes_and_indexed_events() {
        let dd = PricingProfile::for_vendor(Vendor::Datadog);
        let cost = dd.estimate_usd(10_000_000_000, 2_000_000);
        assert!((cost - 4.40).abs() < 1e-9);

        let cw = PricingProfile::for_vendor(Vendor::CloudWatch);
        let cw_cost = cw.estimate_usd(100_000_000_000, 50_000_000);
        assert!((cw_cost - 50.0).abs() < 1e-9);

        assert!((dd.estimate_usd(0, 0) - 0.0).abs() < f64::EPSILON);
    }
}
