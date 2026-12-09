use std::fmt;
use std::hint::black_box;

use axum::http::{HeaderMap, HeaderName, header};

/// Chave de API com `Debug` redigido e comparação em tempo constante contra *timing attacks*.
#[derive(Clone)]
pub struct ApiKey {
    secret: String,
}

impl ApiKey {
    /// Cria uma `ApiKey` rejeitando chaves vazias ou compostas apenas por espaços.
    pub fn new(secret: impl Into<String>) -> Option<Self> {
        let raw = secret.into();
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        Some(Self {
            secret: trimmed.to_owned(),
        })
    }

    /// Compara o segredo em tempo constante (sem curto-circuito no primeiro byte diferente).
    pub fn matches(&self, candidate: &str) -> bool {
        constant_time_eq(self.secret.as_bytes(), candidate.as_bytes())
    }

    /// Exposição controlada apenas dentro da crate `adapters` para montar headers de saída.
    pub(crate) fn as_str(&self) -> &str {
        &self.secret
    }
}

/// Estratégia de autenticação usada pelo Forwarder ao chamar o backend upstream.
#[derive(Clone)]
pub enum UpstreamAuth {
    /// Envia `DD-API-KEY: <secret>` (padrão Datadog Logs Intake).
    DatadogApiKey(ApiKey),
    /// Envia `Authorization: Bearer <secret>`.
    Bearer(ApiKey),
    /// Envia `<header_name>: <secret>`.
    CustomHeader { name: HeaderName, key: ApiKey },
}

impl UpstreamAuth {
    /// Constrói `UpstreamAuth` a partir do nome do header (`dd-api-key`, `bearer` ou header HTTP válido).
    pub fn from_header_spec(header_spec: &str, key: ApiKey) -> Result<Self, String> {
        let trimmed = header_spec.trim();
        if trimmed.eq_ignore_ascii_case("dd-api-key") {
            return Ok(Self::DatadogApiKey(key));
        }
        if trimmed.eq_ignore_ascii_case("bearer") || trimmed.eq_ignore_ascii_case("authorization") {
            return Ok(Self::Bearer(key));
        }
        let name = HeaderName::from_bytes(trimmed.as_bytes())
            .map_err(|_| format!("nome de header HTTP inválido: '{trimmed}'"))?;
        Ok(Self::CustomHeader { name, key })
    }

    /// Retorna o par `(HeaderName, valor)` pronto para injeção na requisição HTTP de saída.
    pub fn header_pair(&self) -> (HeaderName, String) {
        match self {
            Self::DatadogApiKey(key) => (
                HeaderName::from_static("dd-api-key"),
                key.as_str().to_owned(),
            ),
            Self::Bearer(key) => (header::AUTHORIZATION, format!("Bearer {}", key.as_str())),
            Self::CustomHeader { name, key } => (name.clone(), key.as_str().to_owned()),
        }
    }
}

impl fmt::Debug for UpstreamAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DatadogApiKey(_) => f.write_str("UpstreamAuth::DatadogApiKey(\"[REDACTED]\")"),
            Self::Bearer(_) => f.write_str("UpstreamAuth::Bearer(\"[REDACTED]\")"),
            Self::CustomHeader { name, .. } => f
                .debug_struct("UpstreamAuth::CustomHeader")
                .field("name", name)
                .field("key", &"[REDACTED]")
                .finish(),
        }
    }
}

impl fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKey(\"[REDACTED]\")")
    }
}

/// Extrai credencial de `Authorization: Bearer <token>` ou `DD-API-KEY: <token>`.
pub fn extract_api_key(headers: &HeaderMap) -> Option<&str> {
    if let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        let mut parts = auth.splitn(2, char::is_whitespace);
        let scheme = parts.next().unwrap_or("");
        let token = parts.next().map_or("", str::trim);
        if scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() {
            return Some(token);
        }
    }

    headers
        .get("dd-api-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = usize::from(a.len() != b.len());
    for i in 0..max_len {
        let ba = a.get(i).copied().unwrap_or(0);
        let bb = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(ba ^ bb);
    }
    black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use axum::http::{HeaderValue, header};

    use super::*;

    #[test]
    fn rejects_empty_or_whitespace_api_key_and_redacts_debug() {
        assert!(ApiKey::new("").is_none());
        assert!(ApiKey::new("   \t ").is_none());

        let key = ApiKey::new("sift_secret_987654").unwrap();
        let debug_str = format!("{key:?}");
        assert_eq!(debug_str, "ApiKey(\"[REDACTED]\")");
        assert!(!debug_str.contains("sift_secret_987654"));
    }

    #[test]
    fn matches_exact_key_in_constant_time_and_rejects_mismatches() {
        let key = ApiKey::new("super-secret-token-123").unwrap();
        assert!(key.matches("super-secret-token-123"));
        assert!(!key.matches("super-secret-token-124"));
        assert!(!key.matches("super-secret-token-12"));
        assert!(!key.matches("super-secret-token-1234"));
        assert!(!key.matches(""));
    }

    #[test]
    fn extracts_bearer_and_datadog_api_key_headers() {
        let mut h_bearer = HeaderMap::new();
        h_bearer.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer my-token-abc"),
        );
        assert_eq!(extract_api_key(&h_bearer), Some("my-token-abc"));

        let mut h_dd = HeaderMap::new();
        h_dd.insert("dd-api-key", HeaderValue::from_static("dd-key-xyz"));
        assert_eq!(extract_api_key(&h_dd), Some("dd-key-xyz"));

        let mut h_invalid = HeaderMap::new();
        h_invalid.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Basic dXNlcjpwYXNz"),
        );
        assert_eq!(extract_api_key(&h_invalid), None);
    }

    #[test]
    fn upstream_auth_formats_headers_and_redacts_debug() {
        let key = ApiKey::new("dd_live_secret_999").unwrap();

        let dd = UpstreamAuth::DatadogApiKey(key.clone());
        let (name, val) = dd.header_pair();
        assert_eq!(name.as_str(), "dd-api-key");
        assert_eq!(val, "dd_live_secret_999");
        assert!(!format!("{dd:?}").contains("dd_live_secret_999"));

        let bearer = UpstreamAuth::Bearer(key.clone());
        let (b_name, b_val) = bearer.header_pair();
        assert_eq!(b_name, header::AUTHORIZATION);
        assert_eq!(b_val, "Bearer dd_live_secret_999");
        assert!(!format!("{bearer:?}").contains("dd_live_secret_999"));

        let custom = UpstreamAuth::CustomHeader {
            name: HeaderName::from_static("x-api-key"),
            key,
        };
        let (c_name, c_val) = custom.header_pair();
        assert_eq!(c_name.as_str(), "x-api-key");
        assert_eq!(c_val, "dd_live_secret_999");
        assert!(!format!("{custom:?}").contains("dd_live_secret_999"));
    }
}
