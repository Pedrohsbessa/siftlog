use std::collections::HashMap;

use thiserror::Error;

use crate::drain::{DrainConfig, DrainEngine, DrainError, TemplateCluster};
use crate::model::{LogEvent, Severity, TemplateId};
use crate::pricing::PricingProfile;

const OVERFLOW_TEMPLATE_LABEL: &str = "<OVERFLOW>";
const OTHER_SERVICE_LABEL: &str = "<other>";
const MAX_TRACKED_SERVICES: usize = 1_000;

#[derive(Debug, Error)]
pub enum AnalyzerError {
    #[error(transparent)]
    Drain(#[from] DrainError),
    #[error("min_repetitions deve ser >= 2, recebido {0}")]
    InvalidMinRepetitions(u64),
    #[error("aggregation_ratio deve ser >= 2, recebido {0}")]
    InvalidAggregationRatio(u64),
    #[error("monthly_scale deve ser finito e > 0, recebido {0}")]
    InvalidMonthlyScale(f64),
}

/// Política de análise `FinOps` (somente leitura / Dry-Run).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AnalyzerConfig {
    pub drain: DrainConfig,
    /// Mínimo de ocorrências para sugerir agregação de um template `INFO`/`DEBUG`/`TRACE`.
    pub min_repetitions: u64,
    /// Fator médio de compressão estimado ao agregar um template repetitivo por janela.
    pub aggregation_ratio: u64,
    /// Limite rígido de chaves de atributos monitoradas em memória (proteção anti-OOM).
    pub max_tracked_attributes: usize,
    /// Fator multiplicador para projetar o volume da amostra em escala mensal.
    pub monthly_scale: f64,
}

impl Default for AnalyzerConfig {
    fn default() -> Self {
        Self {
            drain: DrainConfig::default(),
            min_repetitions: 5,
            aggregation_ratio: 50,
            max_tracked_attributes: 1_000,
            monthly_scale: 1.0,
        }
    }
}

/// Recomendação determinística de ação `FinOps` para um template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecommendedAction {
    /// Manter 100% dos eventos (alto sinal ou template raro).
    Keep,
    /// Agregar ocorrências repetitivas por janela preservando contagem e estatísticas.
    Aggregate,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TemplateFinding {
    pub template_id: TemplateId,
    pub template: String,
    pub sample_service: String,
    pub highest_severity: Severity,
    pub count: u64,
    pub total_bytes: u64,
    pub share_of_bytes_pct: f64,
    pub action: RecommendedAction,
    pub projected_events_after: u64,
    pub projected_bytes_after: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AttributeFinding {
    pub key: String,
    pub occurrences: u64,
    pub total_bytes: u64,
    pub share_of_bytes_pct: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ServiceBreakdown {
    pub service: String,
    pub events: u64,
    pub total_bytes: u64,
    pub high_signal_events: u64,
    pub share_of_bytes_pct: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CostSummary {
    pub pricing_label: String,
    pub monthly_scale: f64,
    pub current_usd: f64,
    pub projected_usd: f64,
    pub savings_usd: f64,
    pub savings_pct: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FinOpsReport {
    pub total_events: u64,
    pub malformed_lines: u64,
    pub total_bytes: u64,
    pub unique_templates: usize,
    pub overflow_events: u64,
    pub projected_events_after: u64,
    pub projected_bytes_after: u64,
    pub event_reduction_pct: f64,
    pub byte_reduction_pct: f64,
    pub cost: CostSummary,
    pub top_templates: Vec<TemplateFinding>,
    pub top_attributes: Vec<AttributeFinding>,
    pub services: Vec<ServiceBreakdown>,
}

#[derive(Debug)]
struct TemplateStats {
    sample_service: String,
    highest_severity: Severity,
    count: u64,
    total_bytes: u64,
}

#[derive(Debug, Default)]
struct AttributeAcc {
    occurrences: u64,
    total_bytes: u64,
}

#[derive(Debug, Default)]
struct ServiceAcc {
    events: u64,
    total_bytes: u64,
    high_signal_events: u64,
}

/// Motor streaming de Raio-X `FinOps` com consumo limitado de memória.
#[derive(Debug)]
pub struct FinOpsAnalyzer {
    config: AnalyzerConfig,
    drain: DrainEngine,
    total_events: u64,
    malformed_lines: u64,
    total_bytes: u64,
    template_stats: HashMap<TemplateId, TemplateStats>,
    attribute_stats: HashMap<String, AttributeAcc>,
    service_stats: HashMap<String, ServiceAcc>,
}

impl FinOpsAnalyzer {
    pub fn new(config: AnalyzerConfig) -> Result<Self, AnalyzerError> {
        if config.min_repetitions < 2 {
            return Err(AnalyzerError::InvalidMinRepetitions(config.min_repetitions));
        }
        if config.aggregation_ratio < 2 {
            return Err(AnalyzerError::InvalidAggregationRatio(
                config.aggregation_ratio,
            ));
        }
        if !config.monthly_scale.is_finite() || config.monthly_scale <= 0.0 {
            return Err(AnalyzerError::InvalidMonthlyScale(config.monthly_scale));
        }
        let drain = DrainEngine::new(config.drain)?;

        Ok(Self {
            config,
            drain,
            total_events: 0,
            malformed_lines: 0,
            total_bytes: 0,
            template_stats: HashMap::new(),
            attribute_stats: HashMap::new(),
            service_stats: HashMap::new(),
        })
    }

    pub fn ingest(&mut self, event: &LogEvent) {
        let bytes = event.raw_bytes as u64;
        self.total_events += 1;
        self.total_bytes += bytes;

        let matched = self.drain.ingest_message(&event.message);
        self.template_stats
            .entry(matched.template_id)
            .and_modify(|stats| {
                stats.count += 1;
                stats.total_bytes += bytes;
                if event.severity > stats.highest_severity {
                    stats.highest_severity = event.severity;
                }
            })
            .or_insert_with(|| TemplateStats {
                sample_service: event.service.clone(),
                highest_severity: event.severity,
                count: 1,
                total_bytes: bytes,
            });

        self.track_attributes(event);
        self.track_service(event, bytes);
    }

    pub const fn record_malformed(&mut self) {
        self.malformed_lines += 1;
    }

    pub fn build_report(&self, pricing: &PricingProfile, top_n: usize) -> FinOpsReport {
        let mut all_templates = self.build_template_findings();
        let projected_events_after: u64 =
            all_templates.iter().map(|t| t.projected_events_after).sum();
        let projected_bytes_after: u64 =
            all_templates.iter().map(|t| t.projected_bytes_after).sum();

        all_templates.sort_by(|a, b| {
            b.total_bytes
                .cmp(&a.total_bytes)
                .then_with(|| b.count.cmp(&a.count))
                .then_with(|| a.template_id.cmp(&b.template_id))
        });
        all_templates.truncate(top_n);

        let top_attributes = self.build_attribute_findings(top_n);
        let services = self.build_service_breakdowns();

        let current_usd =
            pricing.estimate_usd(self.total_bytes, self.total_events) * self.config.monthly_scale;
        let projected_usd = pricing.estimate_usd(projected_bytes_after, projected_events_after)
            * self.config.monthly_scale;
        let savings_usd = (current_usd - projected_usd).max(0.0);

        FinOpsReport {
            total_events: self.total_events,
            malformed_lines: self.malformed_lines,
            total_bytes: self.total_bytes,
            unique_templates: self.drain.cluster_count(),
            overflow_events: self.drain.overflow_count(),
            projected_events_after,
            projected_bytes_after,
            event_reduction_pct: reduction_pct(self.total_events, projected_events_after),
            byte_reduction_pct: reduction_pct(self.total_bytes, projected_bytes_after),
            cost: CostSummary {
                pricing_label: pricing.label.clone(),
                monthly_scale: self.config.monthly_scale,
                current_usd,
                projected_usd,
                savings_usd,
                savings_pct: float_reduction_pct(current_usd, projected_usd),
            },
            top_templates: all_templates,
            top_attributes,
            services,
        }
    }

    fn track_attributes(&mut self, event: &LogEvent) {
        for attr in &event.attributes {
            if let Some(acc) = self.attribute_stats.get_mut(&attr.key) {
                acc.occurrences += 1;
                acc.total_bytes += attr.byte_len as u64;
            } else if self.attribute_stats.len() < self.config.max_tracked_attributes {
                self.attribute_stats.insert(
                    attr.key.clone(),
                    AttributeAcc {
                        occurrences: 1,
                        total_bytes: attr.byte_len as u64,
                    },
                );
            }
        }
    }

    fn track_service(&mut self, event: &LogEvent, bytes: u64) {
        let high_signal = u64::from(event.severity.is_high_signal());
        if let Some(acc) = self.service_stats.get_mut(&event.service) {
            acc.events += 1;
            acc.total_bytes += bytes;
            acc.high_signal_events += high_signal;
            return;
        }

        let key = if self.service_stats.len() < MAX_TRACKED_SERVICES {
            event.service.clone()
        } else {
            OTHER_SERVICE_LABEL.to_owned()
        };

        let acc = self.service_stats.entry(key).or_default();
        acc.events += 1;
        acc.total_bytes += bytes;
        acc.high_signal_events += high_signal;
    }

    fn build_template_findings(&self) -> Vec<TemplateFinding> {
        self.template_stats
            .iter()
            .map(|(&template_id, stats)| {
                let template = if template_id == TemplateId::OVERFLOW {
                    OVERFLOW_TEMPLATE_LABEL.to_owned()
                } else {
                    self.drain.cluster(template_id).map_or_else(
                        || OVERFLOW_TEMPLATE_LABEL.to_owned(),
                        TemplateCluster::render,
                    )
                };

                let should_aggregate = template_id != TemplateId::OVERFLOW
                    && !stats.highest_severity.is_high_signal()
                    && stats.count >= self.config.min_repetitions;

                let (action, projected_events_after, projected_bytes_after) = if should_aggregate {
                    let after_events = (stats.count / self.config.aggregation_ratio).max(1);
                    let ratio = (after_events as f64) / (stats.count as f64);
                    let after_bytes = ((stats.total_bytes as f64) * ratio).round() as u64;
                    (RecommendedAction::Aggregate, after_events, after_bytes)
                } else {
                    (RecommendedAction::Keep, stats.count, stats.total_bytes)
                };

                TemplateFinding {
                    template_id,
                    template,
                    sample_service: stats.sample_service.clone(),
                    highest_severity: stats.highest_severity,
                    count: stats.count,
                    total_bytes: stats.total_bytes,
                    share_of_bytes_pct: share_pct(stats.total_bytes, self.total_bytes),
                    action,
                    projected_events_after,
                    projected_bytes_after,
                }
            })
            .collect()
    }

    fn build_attribute_findings(&self, top_n: usize) -> Vec<AttributeFinding> {
        let mut attrs: Vec<AttributeFinding> = self
            .attribute_stats
            .iter()
            .map(|(key, acc)| AttributeFinding {
                key: key.clone(),
                occurrences: acc.occurrences,
                total_bytes: acc.total_bytes,
                share_of_bytes_pct: share_pct(acc.total_bytes, self.total_bytes),
            })
            .collect();

        attrs.sort_by(|a, b| {
            b.total_bytes
                .cmp(&a.total_bytes)
                .then_with(|| b.occurrences.cmp(&a.occurrences))
                .then_with(|| a.key.cmp(&b.key))
        });
        attrs.truncate(top_n);
        attrs
    }

    fn build_service_breakdowns(&self) -> Vec<ServiceBreakdown> {
        let mut services: Vec<ServiceBreakdown> = self
            .service_stats
            .iter()
            .map(|(service, acc)| ServiceBreakdown {
                service: service.clone(),
                events: acc.events,
                total_bytes: acc.total_bytes,
                high_signal_events: acc.high_signal_events,
                share_of_bytes_pct: share_pct(acc.total_bytes, self.total_bytes),
            })
            .collect();

        services.sort_by(|a, b| {
            b.total_bytes
                .cmp(&a.total_bytes)
                .then_with(|| b.events.cmp(&a.events))
                .then_with(|| a.service.cmp(&b.service))
        });
        services
    }
}

fn share_pct(part: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        (part as f64) * 100.0 / (total as f64)
    }
}

fn reduction_pct(before: u64, after: u64) -> f64 {
    if before == 0 {
        0.0
    } else {
        (before.saturating_sub(after) as f64) * 100.0 / (before as f64)
    }
}

fn float_reduction_pct(before: f64, after: f64) -> f64 {
    if before <= 0.0 {
        0.0
    } else {
        ((before - after).max(0.0)) * 100.0 / before
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::AttributeSize;
    use crate::pricing::Vendor;

    fn make_event(
        service: &str,
        severity: Severity,
        message: &str,
        raw_bytes: usize,
        attrs: Vec<(&str, usize)>,
    ) -> LogEvent {
        LogEvent {
            timestamp_ms: Some(1_700_000_000_000),
            service: service.to_owned(),
            severity,
            message: message.to_owned(),
            raw_bytes,
            attributes: attrs
                .into_iter()
                .map(|(k, v)| AttributeSize {
                    key: k.to_owned(),
                    byte_len: v,
                })
                .collect(),
        }
    }

    #[test]
    fn empty_analyzer_builds_zeroed_report_without_nan() {
        let analyzer = FinOpsAnalyzer::new(AnalyzerConfig::default()).unwrap();
        let report = analyzer.build_report(&PricingProfile::for_vendor(Vendor::Datadog), 10);

        assert_eq!(report.total_events, 0);
        assert_eq!(report.total_bytes, 0);
        assert_eq!(report.event_reduction_pct, 0.0);
        assert_eq!(report.byte_reduction_pct, 0.0);
        assert_eq!(report.cost.savings_pct, 0.0);
        assert_eq!(report.top_templates.len(), 0);
    }

    #[test]
    fn preserves_high_signal_errors_even_when_highly_repetitive() {
        let mut analyzer = FinOpsAnalyzer::new(AnalyzerConfig::default()).unwrap();
        for i in 0..100 {
            let ev = make_event(
                "payments-api",
                Severity::Error,
                &format!("Database connection timeout attempt={i}"),
                200,
                vec![],
            );
            analyzer.ingest(&ev);
        }

        let report = analyzer.build_report(&PricingProfile::for_vendor(Vendor::Datadog), 5);
        assert_eq!(report.total_events, 100);
        assert_eq!(report.projected_events_after, 100);
        assert_eq!(report.top_templates.len(), 1);
        assert_eq!(report.top_templates[0].action, RecommendedAction::Keep);
        assert_eq!(report.top_templates[0].highest_severity, Severity::Error);
    }

    #[test]
    fn recommends_aggregating_repetitive_info_logs_and_keeps_rare_ones() {
        let mut analyzer = FinOpsAnalyzer::new(AnalyzerConfig {
            min_repetitions: 5,
            aggregation_ratio: 50,
            ..Default::default()
        })
        .unwrap();

        for i in 0..500 {
            let ev = make_event(
                "ingress",
                Severity::Info,
                &format!("GET /healthz ok latency={i}ms"),
                400,
                vec![("k8s_labels", 250)],
            );
            analyzer.ingest(&ev);
        }

        for _ in 0..2 {
            let ev = make_event(
                "checkout",
                Severity::Info,
                "Feature flag reloaded",
                100,
                vec![],
            );
            analyzer.ingest(&ev);
        }

        analyzer.record_malformed();

        let report = analyzer.build_report(&PricingProfile::for_vendor(Vendor::CloudWatch), 5);
        assert_eq!(report.total_events, 502);
        assert_eq!(report.malformed_lines, 1);
        assert_eq!(report.total_bytes, 200_200);
        assert_eq!(report.projected_events_after, 12);
        assert!(report.byte_reduction_pct > 95.0);

        assert_eq!(report.top_templates[0].action, RecommendedAction::Aggregate);
        assert_eq!(report.top_templates[0].count, 500);
        assert_eq!(report.top_templates[1].action, RecommendedAction::Keep);
        assert_eq!(report.top_templates[1].count, 2);

        assert_eq!(report.top_attributes.len(), 1);
        assert_eq!(report.top_attributes[0].key, "k8s_labels");
        assert_eq!(report.top_attributes[0].total_bytes, 125_000);
    }

    #[test]
    fn enforces_attribute_tracking_memory_bound_and_scales_monthly_cost() {
        let mut analyzer = FinOpsAnalyzer::new(AnalyzerConfig {
            max_tracked_attributes: 2,
            monthly_scale: 30.0,
            min_repetitions: 5,
            aggregation_ratio: 10,
            ..Default::default()
        })
        .unwrap();

        for i in 0..100 {
            let ev = make_event(
                "worker",
                Severity::Info,
                &format!("Job {i} completed in 12ms"),
                1_000,
                vec![
                    ("big_blob", 600),
                    ("trace_ctx", 150),
                    (&format!("dynamic_key_{i}"), 50),
                ],
            );
            analyzer.ingest(&ev);
        }

        let pricing = PricingProfile::for_vendor(Vendor::CloudWatch);
        let report = analyzer.build_report(&pricing, 5);

        assert!(report.top_attributes.len() <= 2);
        assert_eq!(report.top_attributes[0].key, "big_blob");
        assert_eq!(report.services.len(), 1);
        assert_eq!(report.services[0].service, "worker");

        let expected_current = pricing.estimate_usd(100_000 * 30, 100 * 30);
        assert!((report.cost.current_usd - expected_current).abs() < 1e-9);
        assert!(report.cost.savings_usd > 0.0);
        assert!(report.cost.savings_pct > 85.0);
    }
}
