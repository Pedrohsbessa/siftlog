use std::fmt;

/// Nível de severidade normalizado de um evento de log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
}

impl Severity {
    /// Faz parsing case-insensitive de nomes comuns de severidade.
    pub fn parse(raw: &str) -> Option<Self> {
        let normalized = raw.trim();
        if normalized.eq_ignore_ascii_case("trace") {
            Some(Self::Trace)
        } else if normalized.eq_ignore_ascii_case("debug") || normalized.eq_ignore_ascii_case("dbg")
        {
            Some(Self::Debug)
        } else if normalized.eq_ignore_ascii_case("info")
            || normalized.eq_ignore_ascii_case("information")
        {
            Some(Self::Info)
        } else if normalized.eq_ignore_ascii_case("warn")
            || normalized.eq_ignore_ascii_case("warning")
        {
            Some(Self::Warn)
        } else if normalized.eq_ignore_ascii_case("err") || normalized.eq_ignore_ascii_case("error")
        {
            Some(Self::Error)
        } else if normalized.eq_ignore_ascii_case("fatal")
            || normalized.eq_ignore_ascii_case("crit")
            || normalized.eq_ignore_ascii_case("critical")
            || normalized.eq_ignore_ascii_case("panic")
            || normalized.eq_ignore_ascii_case("emerg")
        {
            Some(Self::Fatal)
        } else {
            None
        }
    }

    /// Retorna `true` para eventos de alto sinal operacional que nunca devem ser descartados por padrão.
    pub const fn is_high_signal(self) -> bool {
        matches!(self, Self::Warn | Self::Error | Self::Fatal)
    }

    /// Rótulo canônico em maiúsculas.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "TRACE",
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
            Self::Fatal => "FATAL",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Peso em bytes serializados de um atributo de topo do log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributeSize {
    pub key: String,
    pub byte_len: usize,
}

/// Evento de log normalizado usado pelo motor de domínio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEvent {
    pub timestamp_ms: Option<i64>,
    pub service: String,
    pub severity: Severity,
    pub message: String,
    pub raw_bytes: usize,
    pub attributes: Vec<AttributeSize>,
}

/// Identificador estável de um template descoberto pelo Drain.
/// `TemplateId(0)` é reservado para o bucket de overflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TemplateId(pub usize);

impl TemplateId {
    pub const OVERFLOW: Self = Self(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_parses_common_aliases_case_insensitively() {
        assert_eq!(Severity::parse("trace"), Some(Severity::Trace));
        assert_eq!(Severity::parse("DEBUG"), Some(Severity::Debug));
        assert_eq!(Severity::parse("Info"), Some(Severity::Info));
        assert_eq!(Severity::parse("warn"), Some(Severity::Warn));
        assert_eq!(Severity::parse("WARNING"), Some(Severity::Warn));
        assert_eq!(Severity::parse("err"), Some(Severity::Error));
        assert_eq!(Severity::parse("ERROR"), Some(Severity::Error));
        assert_eq!(Severity::parse("fatal"), Some(Severity::Fatal));
        assert_eq!(Severity::parse("CRITICAL"), Some(Severity::Fatal));
        assert_eq!(Severity::parse("panic"), Some(Severity::Fatal));
        assert_eq!(Severity::parse("unknown_lvl"), None);
    }

    #[test]
    fn severity_ordering_and_high_signal_contract() {
        assert!(Severity::Trace < Severity::Debug);
        assert!(Severity::Debug < Severity::Info);
        assert!(Severity::Info < Severity::Warn);
        assert!(Severity::Warn < Severity::Error);
        assert!(Severity::Error < Severity::Fatal);

        assert!(!Severity::Trace.is_high_signal());
        assert!(!Severity::Debug.is_high_signal());
        assert!(!Severity::Info.is_high_signal());
        assert!(Severity::Warn.is_high_signal());
        assert!(Severity::Error.is_high_signal());
        assert!(Severity::Fatal.is_high_signal());
    }

    #[test]
    fn severity_display_uses_canonical_uppercase() {
        assert_eq!(Severity::Info.to_string(), "INFO");
        assert_eq!(Severity::Warn.to_string(), "WARN");
        assert_eq!(Severity::Error.to_string(), "ERROR");
        assert_eq!(Severity::Fatal.to_string(), "FATAL");
    }
}
