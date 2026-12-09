use std::fmt;
use std::hint::black_box;

use axum::http::{HeaderMap, header};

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
}
