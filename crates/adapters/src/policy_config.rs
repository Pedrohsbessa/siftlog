//! Carregamento e validação *fail-closed* de políticas declarativas em `siftlog.toml`.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use serde::Deserialize;
use siftlog_core::model::Severity;
use siftlog_core::policy::{LowSignalMode, PolicyError, PolicySet, ServicePolicy};
use thiserror::Error;

/// Limite máximo de tamanho do arquivo `siftlog.toml` (proteção anti-DoS).
pub const MAX_POLICY_FILE_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Error)]
pub enum PolicyConfigError {
    #[error("erro de I/O ao ler arquivo de política: {0}")]
    Io(#[from] io::Error),
    #[error("arquivo de política excede o limite de {MAX_POLICY_FILE_BYTES} bytes")]
    FileTooLarge,
    #[error("erro de sintaxe ou campo desconhecido no TOML: {0}")]
    Parse(#[from] toml::de::Error),
    #[error(
        "severidade inválida '{value}' na política '{scope}' (use trace|debug|info|warn|error|fatal)"
    )]
    InvalidSeverity { scope: String, value: String },
    #[error(
        "low_signal_mode inválido '{value}' na política '{scope}' (use aggregate|passthrough|drop)"
    )]
    InvalidLowSignalMode { scope: String, value: String },
    #[error("política '{scope}' não pode definir window_secs e window_ms simultaneamente")]
    ConflictingWindowFields { scope: String },
    #[error(transparent)]
    Validation(#[from] PolicyError),
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicyFile {
    #[serde(default)]
    defaults: RawRuleOverrides,
    #[serde(default)]
    services: BTreeMap<String, RawRuleOverrides>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRuleOverrides {
    window_secs: Option<u64>,
    window_ms: Option<i64>,
    spike_cap: Option<u64>,
    spike_multiplier: Option<f64>,
    high_signal_min: Option<String>,
    low_signal_mode: Option<String>,
    #[serde(default)]
    drop_attributes: Vec<String>,
}

/// Lê e valida um arquivo `siftlog.toml` do disco com teto rígido anti-DoS de 1 MiB.
pub fn load_policy_file(path: &Path) -> Result<PolicySet, PolicyConfigError> {
    let file = File::open(path)?;
    let mut buf = Vec::new();
    file.take(MAX_POLICY_FILE_BYTES + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_POLICY_FILE_BYTES {
        return Err(PolicyConfigError::FileTooLarge);
    }
    let content =
        String::from_utf8(buf).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    parse_policy_toml(&content)
}

/// Faz parse e validação completa de uma string TOML em um `PolicySet` pronto para uso no domínio.
pub fn parse_policy_toml(content: &str) -> Result<PolicySet, PolicyConfigError> {
    let raw: RawPolicyFile = toml::from_str(content)?;
    let defaults = convert_rule("defaults", raw.defaults)?;

    let mut services = HashMap::with_capacity(raw.services.len());
    for (name, rule) in raw.services {
        let converted = convert_rule(&name, rule)?;
        services.insert(name, converted);
    }

    let policy_set = PolicySet {
        default_window_ms: defaults.window_ms,
        default_spike_hard_cap: defaults.spike_hard_cap,
        default_spike_multiplier: defaults.spike_multiplier,
        default_high_signal_min: defaults.high_signal_min,
        default_low_signal_mode: defaults.low_signal_mode,
        default_drop_attributes: defaults.drop_attributes,
        services,
    };
    policy_set.validate()?;
    Ok(policy_set)
}

fn convert_rule(scope: &str, raw: RawRuleOverrides) -> Result<ServicePolicy, PolicyConfigError> {
    let window_ms = match (raw.window_secs, raw.window_ms) {
        (Some(_), Some(_)) => {
            return Err(PolicyConfigError::ConflictingWindowFields {
                scope: scope.to_owned(),
            });
        }
        (Some(secs), None) => Some(i64::try_from(secs.saturating_mul(1_000)).unwrap_or(i64::MAX)),
        (None, Some(ms)) => Some(ms),
        (None, None) => None,
    };

    let high_signal_min =
        match raw.high_signal_min {
            Some(raw_sev) => Some(Severity::parse(&raw_sev).ok_or_else(|| {
                PolicyConfigError::InvalidSeverity {
                    scope: scope.to_owned(),
                    value: raw_sev,
                }
            })?),
            None => None,
        };

    let low_signal_mode = match raw.low_signal_mode {
        Some(raw_mode) => Some(LowSignalMode::parse(&raw_mode).ok_or_else(|| {
            PolicyConfigError::InvalidLowSignalMode {
                scope: scope.to_owned(),
                value: raw_mode,
            }
        })?),
        None => None,
    };

    Ok(ServicePolicy {
        window_ms,
        spike_hard_cap: raw.spike_cap,
        spike_multiplier: raw.spike_multiplier,
        high_signal_min,
        low_signal_mode,
        drop_attributes: raw.drop_attributes,
    })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn parses_declarative_toml_with_defaults_and_per_service_rules() {
        let toml_text = r#"
            [defaults]
            window_secs = 30
            spike_cap = 400
            spike_multiplier = 5.5
            high_signal_min = "warn"
            low_signal_mode = "aggregate"
            drop_attributes = ["docker_labels"]

            [services.payments-api]
            low_signal_mode = "passthrough"
            spike_cap = 2000

            [services.noisy-cron]
            low_signal_mode = "drop"
            high_signal_min = "error"
            window_ms = 500
            drop_attributes = ["captured_headers"]
        "#;

        let ps = parse_policy_toml(toml_text).unwrap();
        assert_eq!(ps.default_window_ms, Some(30_000));
        assert_eq!(ps.default_spike_hard_cap, Some(400));
        assert_eq!(ps.default_drop_attributes, vec!["docker_labels"]);
        assert_eq!(ps.service_count(), 2);

        let pay = ps.resolve("payments-api", 60_000, 500, 6.0);
        assert_eq!(pay.low_signal_mode, LowSignalMode::PassThrough);
        assert_eq!(pay.spike_hard_cap, 2_000);
        assert_eq!(pay.window_ms, 30_000);

        let cron = ps.resolve("noisy-cron", 60_000, 500, 6.0);
        assert_eq!(cron.low_signal_mode, LowSignalMode::Drop);
        assert_eq!(cron.high_signal_min, Severity::Error);
        assert_eq!(cron.window_ms, 500);
    }

    #[test]
    fn rejects_unknown_fields_invalid_enums_and_oversized_files_fail_closed() {
        // Typo em nome de campo -> rejeitado via deny_unknown_fields
        let typo = "
            [defaults]
            windwo_secs = 10
        ";
        assert!(matches!(
            parse_policy_toml(typo),
            Err(PolicyConfigError::Parse(_))
        ));

        // Severidade desconhecida
        let bad_sev = r#"
            [services.api]
            high_signal_min = "extreme"
        "#;
        assert!(matches!(
            parse_policy_toml(bad_sev),
            Err(PolicyConfigError::InvalidSeverity { .. })
        ));

        // Modo desconhecido
        let bad_mode = r#"
            [services.api]
            low_signal_mode = "sample_random"
        "#;
        assert!(matches!(
            parse_policy_toml(bad_mode),
            Err(PolicyConfigError::InvalidLowSignalMode { .. })
        ));

        // Conflito window_secs + window_ms
        let conflict = "
            [defaults]
            window_secs = 10
            window_ms = 5000
        ";
        assert!(matches!(
            parse_policy_toml(conflict),
            Err(PolicyConfigError::ConflictingWindowFields { .. })
        ));

        // Validação de domínio (spike_cap = 0)
        let bad_cap = "
            [services.api]
            spike_cap = 0
        ";
        assert!(matches!(
            parse_policy_toml(bad_cap),
            Err(PolicyConfigError::Validation(_))
        ));

        // Arquivo acima de 1 MiB -> FileTooLarge
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("huge.toml");
        fs::write(&path, vec![b'#'; (MAX_POLICY_FILE_BYTES + 16) as usize]).unwrap();
        assert!(matches!(
            load_policy_file(&path),
            Err(PolicyConfigError::FileTooLarge)
        ));
    }
}
