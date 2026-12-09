use std::fmt::Write as _;

use serde::Serialize;
use siftlog_adapters::archive::ReplayOutcome;
use siftlog_adapters::filter::FilterOutcome;
use siftlog_core::analyzer::{
    AttributeFinding, CostSummary, FinOpsReport, RecommendedAction, ServiceBreakdown,
    TemplateFinding,
};
use siftlog_core::ports::{SpikeAlert, SpikeReason};

/// Renderiza o relatório `FinOps` como texto tabular legível para terminal.
pub fn render_table(report: &FinOpsReport, elapsed_ms: f64) -> String {
    let mut out = String::with_capacity(2048);
    write_summary(&mut out, report, elapsed_ms);
    write_templates_section(&mut out, &report.top_templates);
    write_attributes_section(&mut out, &report.top_attributes);
    write_services_section(&mut out, &report.services);
    out
}

fn write_summary(out: &mut String, report: &FinOpsReport, elapsed_ms: f64) {
    let throughput = if elapsed_ms > 0.0 {
        (report.total_events as f64) / (elapsed_ms / 1000.0)
    } else {
        0.0
    };

    let _ = writeln!(
        out,
        "=========================================================================="
    );
    let _ = writeln!(out, "  siftlog — Raio-X FinOps de Observabilidade");
    let _ = writeln!(
        out,
        "=========================================================================="
    );
    let _ = writeln!(
        out,
        "  Eventos analisados : {}  (malformados: {}, overflow: {})",
        format_u64(report.total_events),
        format_u64(report.malformed_lines),
        format_u64(report.overflow_events),
    );
    let _ = writeln!(
        out,
        "  Volume bruto       : {}  -> projetado: {}  (-{:.1}%)",
        format_bytes(report.total_bytes),
        format_bytes(report.projected_bytes_after),
        report.byte_reduction_pct,
    );
    let _ = writeln!(
        out,
        "  Eventos projetados : {}  -> {}  (-{:.1}%)",
        format_u64(report.total_events),
        format_u64(report.projected_events_after),
        report.event_reduction_pct,
    );
    let _ = writeln!(
        out,
        "  Templates únicos   : {}  |  Tempo: {:.1} ms ({} ev/s)",
        report.unique_templates,
        elapsed_ms,
        format_u64(throughput.round() as u64),
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "  Estimativa Financeira ({}, escala x{:.1})",
        report.cost.pricing_label, report.cost.monthly_scale
    );
    let _ = writeln!(
        out,
        "    Custo atual      : ${:.2}",
        report.cost.current_usd
    );
    let _ = writeln!(
        out,
        "    Custo otimizado  : ${:.2}",
        report.cost.projected_usd
    );
    let _ = writeln!(
        out,
        "    Economia estimada: ${:.2}  (-{:.1}%)",
        report.cost.savings_usd, report.cost.savings_pct
    );
}

fn write_templates_section(out: &mut String, templates: &[TemplateFinding]) {
    if templates.is_empty() {
        return;
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "Top Templates por Volume:");
    let _ = writeln!(
        out,
        "  {:<10} {:<6} {:>9} {:>10} {:>6}  {:<16} Template",
        "AÇÃO", "SEV", "EVENTOS", "VOLUME", "%VOL", "SERVIÇO"
    );
    let _ = writeln!(out, "  {}", "-".repeat(92));
    for item in templates {
        let badge = match item.action {
            RecommendedAction::Aggregate => "AGGREGATE",
            RecommendedAction::Keep => "KEEP",
        };
        let _ = writeln!(
            out,
            "  {:<10} {:<6} {:>9} {:>10} {:>5.1}%  {:<16} {}",
            badge,
            item.highest_severity.as_str(),
            format_u64(item.count),
            format_bytes(item.total_bytes),
            item.share_of_bytes_pct,
            truncate(&item.sample_service, 16),
            truncate(&item.template, 68),
        );
    }
}

fn write_attributes_section(out: &mut String, attributes: &[AttributeFinding]) {
    if attributes.is_empty() {
        return;
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "Top Atributos JSON Obesos:");
    let _ = writeln!(
        out,
        "  {:<24} {:>10} {:>11} {:>8}",
        "ATRIBUTO", "OCORR.", "VOLUME", "%TOTAL"
    );
    let _ = writeln!(out, "  {}", "-".repeat(58));
    for attr in attributes {
        let _ = writeln!(
            out,
            "  {:<24} {:>10} {:>11} {:>7.1}%",
            truncate(&attr.key, 24),
            format_u64(attr.occurrences),
            format_bytes(attr.total_bytes),
            attr.share_of_bytes_pct,
        );
    }
}

fn write_services_section(out: &mut String, services: &[ServiceBreakdown]) {
    if services.is_empty() {
        return;
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "Distribuição por Serviço:");
    let _ = writeln!(
        out,
        "  {:<22} {:>10} {:>11} {:>8} {:>10}",
        "SERVIÇO", "EVENTOS", "VOLUME", "%TOTAL", "WARN/ERR+"
    );
    let _ = writeln!(out, "  {}", "-".repeat(66));
    for svc in services {
        let _ = writeln!(
            out,
            "  {:<22} {:>10} {:>11} {:>7.1}% {:>10}",
            truncate(&svc.service, 22),
            format_u64(svc.events),
            format_bytes(svc.total_bytes),
            svc.share_of_bytes_pct,
            format_u64(svc.high_signal_events),
        );
    }
}

/// Renderiza o resumo operacional do comando `siftlog filter` para exibição em `stderr`.
pub fn render_filter_summary(
    outcome: &FilterOutcome,
    alerts: &[SpikeAlert],
    elapsed_ms: f64,
) -> String {
    let mut out = String::with_capacity(1024);
    let stats = outcome.stats;
    let output_records = stats.output_records();
    let event_red = if stats.input_events == 0 {
        0.0
    } else {
        (stats.input_events.saturating_sub(output_records) as f64) * 100.0
            / (stats.input_events as f64)
    };
    let byte_red = if stats.input_bytes == 0 {
        0.0
    } else {
        (stats.input_bytes.saturating_sub(outcome.output_bytes) as f64) * 100.0
            / (stats.input_bytes as f64)
    };

    let _ = writeln!(
        out,
        "=========================================================================="
    );
    let _ = writeln!(out, "  siftlog filter — Resumo da Redução Ativa");
    let _ = writeln!(
        out,
        "=========================================================================="
    );
    let _ = writeln!(
        out,
        "  Entrada  : {} eventos ({})  |  malformados: {}",
        format_u64(stats.input_events),
        format_bytes(stats.input_bytes),
        format_u64(outcome.malformed_lines),
    );
    let _ = writeln!(
        out,
        "  Saída    : {} registros ({})  |  redução: -{:.1}% eventos / -{:.1}% bytes",
        format_u64(output_records),
        format_bytes(outcome.output_bytes),
        event_red,
        byte_red,
    );
    let policy_drop_note = if stats.dropped_by_policy > 0 {
        format!(
            " | {} descartados por política",
            format_u64(stats.dropped_by_policy)
        )
    } else {
        String::new()
    };
    let _ = writeln!(
        out,
        "  Detalhes : {} pass-through | {} agregados -> {} resumos | {} descartados por spike{policy_drop_note}",
        format_u64(stats.passed_through),
        format_u64(stats.aggregated_events),
        format_u64(stats.emitted_summaries),
        format_u64(stats.dropped_by_spike),
    );
    let _ = writeln!(
        out,
        "  Atributos removidos: {} ocorrências  |  Tempo: {:.1} ms",
        format_u64(outcome.dropped_attribute_hits),
        elapsed_ms,
    );

    if let Some(arch) = outcome.archive_stats {
        let eviction_note = if arch.segments_evicted > 0 {
            format!(
                " | podados: {} segs ({})",
                arch.segments_evicted,
                format_bytes(arch.bytes_evicted),
            )
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "  Flight Recorder    : {} eventos em {} segmentos | {} -> {} (-{:.1}% Gzip){eviction_note}",
            format_u64(arch.events_archived),
            arch.segments_written,
            format_bytes(arch.raw_bytes),
            format_bytes(arch.compressed_bytes),
            arch.compression_savings_pct(),
        );
    }

    write_spike_alerts(&mut out, alerts);

    out
}

fn write_spike_alerts(out: &mut String, alerts: &[SpikeAlert]) {
    if alerts.is_empty() {
        return;
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "Alertas de Spike Circuit Breaker ({}):", alerts.len());
    for alert in alerts.iter().take(10) {
        let reason = match alert.reason {
            SpikeReason::HardCapExceeded { cap } => format!("hard_cap>{cap}"),
            SpikeReason::AnomalyMultiplier { multiplier } => {
                format!("ewma>{multiplier:.1}x (base={:.1})", alert.baseline_ewma)
            }
        };
        let _ = writeln!(
            out,
            "  [SPIKE] {:<16} {:<5} count={} ({}) -> {}",
            truncate(&alert.service, 16),
            alert.severity.as_str(),
            alert.count_in_bucket,
            reason,
            truncate(&alert.template, 56),
        );
    }
}

/// Renderiza o resumo de consulta/reidratação do comando `siftlog replay` para `stderr`.
pub fn render_replay_summary(
    outcome: &ReplayOutcome,
    target_label: &str,
    elapsed_ms: f64,
) -> String {
    let mut out = String::with_capacity(512);
    let _ = writeln!(
        out,
        "=========================================================================="
    );
    let _ = writeln!(
        out,
        "  siftlog replay — Recuperação Lossless (Flight Recorder)"
    );
    let _ = writeln!(
        out,
        "=========================================================================="
    );
    let _ = writeln!(
        out,
        "  Segmentos : {} total | {} lidos | {} podados por zone-map (0 bytes descomprimidos)",
        outcome.segments_total, outcome.segments_scanned, outcome.segments_pruned,
    );
    let _ = writeln!(
        out,
        "  Eventos   : {} inspecionados -> {} recuperados ({})",
        format_u64(outcome.events_scanned),
        format_u64(outcome.events_matched),
        format_bytes(outcome.bytes_emitted),
    );
    let _ = writeln!(
        out,
        "  Destino   : {target_label}  |  Tempo: {elapsed_ms:.1} ms"
    );
    out
}

/// Serializa o relatório `FinOps` como JSON estruturado usando DTOs dedicados de apresentação.
pub fn render_json(report: &FinOpsReport, elapsed_ms: f64) -> Result<String, serde_json::Error> {
    let dto = ReportDto::from_domain(report, elapsed_ms);
    serde_json::to_string_pretty(&dto)
}

#[derive(Serialize)]
struct ReportDto<'a> {
    total_events: u64,
    malformed_lines: u64,
    total_bytes: u64,
    unique_templates: usize,
    overflow_events: u64,
    projected_events_after: u64,
    projected_bytes_after: u64,
    event_reduction_pct: f64,
    byte_reduction_pct: f64,
    elapsed_ms: f64,
    cost: CostDto<'a>,
    top_templates: Vec<TemplateDto<'a>>,
    top_attributes: Vec<AttributeDto<'a>>,
    services: Vec<ServiceDto<'a>>,
}

#[derive(Serialize)]
struct CostDto<'a> {
    pricing_label: &'a str,
    monthly_scale: f64,
    current_usd: f64,
    projected_usd: f64,
    savings_usd: f64,
    savings_pct: f64,
}

#[derive(Serialize)]
struct TemplateDto<'a> {
    template_id: usize,
    template: &'a str,
    sample_service: &'a str,
    highest_severity: &'static str,
    count: u64,
    total_bytes: u64,
    share_of_bytes_pct: f64,
    action: &'static str,
    projected_events_after: u64,
    projected_bytes_after: u64,
}

#[derive(Serialize)]
struct AttributeDto<'a> {
    key: &'a str,
    occurrences: u64,
    total_bytes: u64,
    share_of_bytes_pct: f64,
}

#[derive(Serialize)]
struct ServiceDto<'a> {
    service: &'a str,
    events: u64,
    total_bytes: u64,
    high_signal_events: u64,
    share_of_bytes_pct: f64,
}

impl<'a> ReportDto<'a> {
    fn from_domain(report: &'a FinOpsReport, elapsed_ms: f64) -> Self {
        Self {
            total_events: report.total_events,
            malformed_lines: report.malformed_lines,
            total_bytes: report.total_bytes,
            unique_templates: report.unique_templates,
            overflow_events: report.overflow_events,
            projected_events_after: report.projected_events_after,
            projected_bytes_after: report.projected_bytes_after,
            event_reduction_pct: report.event_reduction_pct,
            byte_reduction_pct: report.byte_reduction_pct,
            elapsed_ms,
            cost: CostDto::from_domain(&report.cost),
            top_templates: report
                .top_templates
                .iter()
                .map(TemplateDto::from_domain)
                .collect(),
            top_attributes: report
                .top_attributes
                .iter()
                .map(AttributeDto::from_domain)
                .collect(),
            services: report
                .services
                .iter()
                .map(ServiceDto::from_domain)
                .collect(),
        }
    }
}

impl<'a> CostDto<'a> {
    fn from_domain(cost: &'a CostSummary) -> Self {
        Self {
            pricing_label: &cost.pricing_label,
            monthly_scale: cost.monthly_scale,
            current_usd: cost.current_usd,
            projected_usd: cost.projected_usd,
            savings_usd: cost.savings_usd,
            savings_pct: cost.savings_pct,
        }
    }
}

impl<'a> TemplateDto<'a> {
    fn from_domain(item: &'a TemplateFinding) -> Self {
        Self {
            template_id: item.template_id.0,
            template: &item.template,
            sample_service: &item.sample_service,
            highest_severity: item.highest_severity.as_str(),
            count: item.count,
            total_bytes: item.total_bytes,
            share_of_bytes_pct: item.share_of_bytes_pct,
            action: match item.action {
                RecommendedAction::Aggregate => "aggregate",
                RecommendedAction::Keep => "keep",
            },
            projected_events_after: item.projected_events_after,
            projected_bytes_after: item.projected_bytes_after,
        }
    }
}

impl<'a> AttributeDto<'a> {
    fn from_domain(attr: &'a AttributeFinding) -> Self {
        Self {
            key: &attr.key,
            occurrences: attr.occurrences,
            total_bytes: attr.total_bytes,
            share_of_bytes_pct: attr.share_of_bytes_pct,
        }
    }
}

impl<'a> ServiceDto<'a> {
    fn from_domain(svc: &'a ServiceBreakdown) -> Self {
        Self {
            service: &svc.service,
            events: svc.events,
            total_bytes: svc.total_bytes,
            high_signal_events: svc.high_signal_events,
            share_of_bytes_pct: svc.share_of_bytes_pct,
        }
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1_000.0;
    const MB: f64 = 1_000_000.0;
    const GB: f64 = 1_000_000_000.0;

    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

fn format_u64(value: u64) -> String {
    let digits = value.to_string();
    let bytes = digits.as_bytes();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (idx, &b) in bytes.iter().enumerate() {
        if idx > 0 && (bytes.len() - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(char::from(b));
    }
    out
}

fn truncate(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(3)).collect();
    out.push_str("...");
    out
}

#[cfg(test)]
mod tests {
    use siftlog_core::analyzer::{AnalyzerConfig, FinOpsAnalyzer};
    use siftlog_core::pricing::{PricingProfile, Vendor};

    use super::*;

    #[test]
    fn formats_bytes_and_numbers_cleanly() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2_500), "2.5 KB");
        assert_eq!(format_bytes(12_500_000), "12.50 MB");
        assert_eq!(format_bytes(3_400_000_000), "3.40 GB");
        assert_eq!(format_u64(1_234_567), "1,234,567");
    }

    #[test]
    fn renders_valid_json_and_table_from_report() {
        let analyzer = FinOpsAnalyzer::new(AnalyzerConfig::default()).unwrap();
        let report = analyzer.build_report(&PricingProfile::for_vendor(Vendor::Datadog), 5);

        let table = render_table(&report, 12.5);
        assert!(table.contains("siftlog — Raio-X FinOps"));
        assert!(table.contains("Datadog"));

        let json_str = render_json(&report, 12.5).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed["cost"]["pricing_label"], "Datadog");
    }
}
