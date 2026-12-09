use std::borrow::Cow;

pub const WILDCARD: &str = "<*>";
pub const MASK_UUID: &str = "<UUID>";
pub const MASK_IP: &str = "<IP>";
pub const MASK_TS: &str = "<TS>";
pub const MASK_EMAIL: &str = "<EMAIL>";
pub const MASK_HEX: &str = "<HEX>";
pub const MASK_NUM: &str = "<NUM>";

const WRAPPER_CHARS: &[char] = &['(', ')', '[', ']', '{', '}', '"', '\'', ',', ';'];

/// Divide uma mensagem de log em tokens semânticos mascarando valores dinâmicos.
/// Tokens estáticos são emprestados (`Cow::Borrowed`) sem alocação extra na heap.
pub fn tokenize(message: &str) -> Vec<Cow<'_, str>> {
    message
        .split_whitespace()
        .filter_map(normalize_token)
        .collect()
}

/// Indica se o token já é uma máscara dinâmica ou contém dígitos (usado pelo Drain).
pub fn is_dynamic_token(token: &str) -> bool {
    (token.starts_with('<') && token.ends_with('>'))
        || token.contains("=<")
        || token.bytes().any(|b| b.is_ascii_digit())
}

fn normalize_token(raw: &str) -> Option<Cow<'_, str>> {
    let trimmed = strip_wrappers(raw);
    if trimmed.is_empty() {
        return None;
    }

    if let Some((key, raw_val)) = trimmed.split_once('=')
        && is_valid_kv_key(key)
        && !raw_val.is_empty()
    {
        let val = strip_wrappers(raw_val);
        if let Some(mask) = classify_scalar(val) {
            return Some(Cow::Owned(format!("{key}={mask}")));
        }
        if let Some(masked_path) = mask_path_segments(val) {
            return Some(Cow::Owned(format!("{key}={masked_path}")));
        }
        if val.len() == raw_val.len() {
            return Some(Cow::Borrowed(trimmed));
        }
        return Some(Cow::Owned(format!("{key}={val}")));
    }

    if let Some(mask) = classify_scalar(trimmed) {
        return Some(Cow::Borrowed(mask));
    }
    if let Some(masked_path) = mask_path_segments(trimmed) {
        return Some(Cow::Owned(masked_path));
    }

    Some(Cow::Borrowed(trimmed))
}

fn strip_wrappers(token: &str) -> &str {
    token.trim_matches(WRAPPER_CHARS)
}

fn mask_path_segments(path: &str) -> Option<String> {
    if !path.starts_with('/') || path.len() <= 1 {
        return None;
    }
    let has_dynamic = path
        .split('/')
        .any(|seg| !seg.is_empty() && classify_scalar(seg).is_some());
    if !has_dynamic {
        return None;
    }

    let mut out = String::with_capacity(path.len());
    for (idx, seg) in path.split('/').enumerate() {
        if idx > 0 {
            out.push('/');
        }
        if !seg.is_empty() {
            out.push_str(classify_scalar(seg).unwrap_or(seg));
        }
    }
    Some(out)
}

fn is_valid_kv_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn classify_scalar(token: &str) -> Option<&'static str> {
    if is_uuid(token) {
        Some(MASK_UUID)
    } else if is_iso_timestamp(token) {
        Some(MASK_TS)
    } else if is_ipv4(token) {
        Some(MASK_IP)
    } else if is_email(token) {
        Some(MASK_EMAIL)
    } else if is_number_or_quantity(token) {
        Some(MASK_NUM)
    } else if is_hex_literal(token) {
        Some(MASK_HEX)
    } else {
        None
    }
}

fn is_uuid(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    bytes.iter().enumerate().all(|(idx, &b)| match idx {
        8 | 13 | 18 | 23 => b == b'-',
        _ => b.is_ascii_hexdigit(),
    })
}

fn is_iso_timestamp(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 19 {
        return false;
    }
    bytes[0..4].iter().all(u8::is_ascii_digit)
        && bytes[4] == b'-'
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[7] == b'-'
        && bytes[8..10].iter().all(u8::is_ascii_digit)
        && matches!(bytes[10], b'T' | b't')
        && bytes[11..13].iter().all(u8::is_ascii_digit)
        && bytes[13] == b':'
        && bytes[14..16].iter().all(u8::is_ascii_digit)
        && bytes[16] == b':'
        && bytes[17..19].iter().all(u8::is_ascii_digit)
}

fn is_ipv4(s: &str) -> bool {
    let host = match s.split_once(':') {
        Some((h, port)) => {
            if port.is_empty() || port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            h
        }
        None => s,
    };

    let mut octets = host.split('.');
    let mut count = 0_usize;
    for part in &mut octets {
        if part.is_empty() || part.parse::<u8>().is_err() {
            return false;
        }
        count += 1;
    }
    count == 4
}

fn is_email(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return false;
    }
    if !local
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
    {
        return false;
    }
    domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

fn is_hex_literal(s: &str) -> bool {
    if let Some(rest) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return rest.len() >= 2 && rest.bytes().all(|b| b.is_ascii_hexdigit());
    }
    s.len() >= 8
        && s.bytes().all(|b| b.is_ascii_hexdigit())
        && s.bytes().any(|b| b.is_ascii_digit())
}

fn is_number_or_quantity(s: &str) -> bool {
    let rest = s
        .strip_prefix('-')
        .or_else(|| s.strip_prefix('+'))
        .unwrap_or(s);

    let bytes = rest.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_digit() {
        return false;
    }

    let mut idx = 0;
    let mut seen_dot = false;
    while idx < bytes.len() {
        if bytes[idx].is_ascii_digit() {
            idx += 1;
        } else if bytes[idx] == b'.'
            && !seen_dot
            && idx + 1 < bytes.len()
            && bytes[idx + 1].is_ascii_digit()
        {
            seen_dot = true;
            idx += 1;
        } else {
            break;
        }
    }

    let suffix = &rest[idx..];
    suffix.is_empty() || is_known_unit(suffix)
}

fn is_known_unit(suffix: &str) -> bool {
    matches!(
        suffix,
        "%" | "ns"
            | "us"
            | "µs"
            | "ms"
            | "s"
            | "m"
            | "h"
            | "b"
            | "B"
            | "kb"
            | "KB"
            | "KiB"
            | "mb"
            | "MB"
            | "MiB"
            | "gb"
            | "GB"
            | "GiB"
            | "tb"
            | "TB"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_strings(tokens: Vec<Cow<'_, str>>) -> Vec<String> {
        tokens.into_iter().map(Cow::into_owned).collect()
    }

    #[test]
    fn empty_or_whitespace_message_returns_empty_tokens() {
        assert_eq!(tokenize("").len(), 0);
        assert_eq!(tokenize("   \t\n  ").len(), 0);
    }

    #[test]
    fn static_words_are_borrowed_without_heap_allocation() {
        let tokens = tokenize("GET /healthz ok");
        assert_eq!(tokens.len(), 3);
        assert!(matches!(tokens[0], Cow::Borrowed("GET")));
        assert!(matches!(tokens[1], Cow::Borrowed("/healthz")));
        assert!(matches!(tokens[2], Cow::Borrowed("ok")));
    }

    #[test]
    fn masks_uuids_ips_timestamps_and_emails() {
        let msg = "User pedro@example.com from 10.0.4.21:8080 req 550e8400-e29b-41d4-a716-446655440000 at 2026-12-08T21:50:00Z";
        let got = to_strings(tokenize(msg));
        assert_eq!(
            got,
            vec![
                "User", "<EMAIL>", "from", "<IP>", "req", "<UUID>", "at", "<TS>"
            ]
        );
    }

    #[test]
    fn masks_numbers_floats_durations_and_sizes() {
        let msg = "Processed 42 items in 125.4ms using 512KB retry -1 rate 99.5%";
        let got = to_strings(tokenize(msg));
        assert_eq!(
            got,
            vec![
                "Processed",
                "<NUM>",
                "items",
                "in",
                "<NUM>",
                "using",
                "<NUM>",
                "retry",
                "<NUM>",
                "rate",
                "<NUM>"
            ]
        );
    }

    #[test]
    fn masks_hex_without_corrupting_normal_words() {
        let msg = "commit a3f901c2b8 addr 0xdeadbeef feedback failed";
        let got = to_strings(tokenize(msg));
        assert_eq!(
            got,
            vec!["commit", "<HEX>", "addr", "<HEX>", "feedback", "failed"]
        );
    }

    #[test]
    fn preserves_keys_in_key_value_pairs() {
        let msg = "request completed user_id=98123 trace=550e8400-e29b-41d4-a716-446655440000 status=ok ip=192.168.1.10";
        let got = to_strings(tokenize(msg));
        assert_eq!(
            got,
            vec![
                "request",
                "completed",
                "user_id=<NUM>",
                "trace=<UUID>",
                "status=ok",
                "ip=<IP>"
            ]
        );
    }

    #[test]
    fn strips_surrounding_punctuation_before_masking() {
        let msg = "order (550e8400-e29b-41d4-a716-446655440000) latency=42ms, host=\"10.0.0.1\"";
        let got = to_strings(tokenize(msg));
        assert_eq!(got, vec!["order", "<UUID>", "latency=<NUM>", "host=<IP>"]);
    }

    #[test]
    fn detects_dynamic_tokens_for_drain_routing() {
        assert!(is_dynamic_token(MASK_UUID));
        assert!(is_dynamic_token(MASK_NUM));
        assert!(is_dynamic_token(WILDCARD));
        assert!(is_dynamic_token("user_id=<NUM>"));
        assert!(is_dynamic_token("v2"));
        assert!(!is_dynamic_token("checkout"));
        assert!(!is_dynamic_token("status=ok"));
    }

    #[test]
    fn masks_dynamic_segments_inside_http_paths_and_kv_paths() {
        let msg = "POST /api/items/550e8400-e29b-41d4-a716-446655440000 /api/v1/users/42/orders/9876 route=/api/status/503";
        let got = to_strings(tokenize(msg));
        assert_eq!(
            got,
            vec![
                "POST",
                "/api/items/<UUID>",
                "/api/v1/users/<NUM>/orders/<NUM>",
                "route=/api/status/<NUM>"
            ]
        );

        // Paths puramente estáticos continuam sendo emprestados sem alocação
        let static_tokens = tokenize("GET /api/health path=/api/health");
        assert!(matches!(static_tokens[1], Cow::Borrowed("/api/health")));
        assert!(matches!(
            static_tokens[2],
            Cow::Borrowed("path=/api/health")
        ));
    }
}
