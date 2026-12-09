use std::fmt::{self, Write as _};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ring::{digest, hmac};
use thiserror::Error;

use crate::proxy::auth::ApiKey;

#[derive(Debug, Error)]
pub enum S3Error {
    #[error("endpoint S3 inválido: {0}")]
    InvalidEndpoint(String),
    #[error("bucket S3 não pode ser vazio")]
    InvalidBucket,
    #[error("erro de I/O ao ler arquivo para upload S3: {0}")]
    Io(#[from] std::io::Error),
    #[error("erro HTTP durante upload S3: {0}")]
    Http(#[from] reqwest::Error),
    #[error("upload S3 rejeitado com HTTP {status}: {body}")]
    Rejected { status: u16, body: String },
}

/// Configuração S3-compatible (AWS S3, `MinIO`, Cloudflare R2, `SeaweedFS`).
#[derive(Clone)]
pub struct S3ArchiveConfig {
    pub endpoint: String,
    pub bucket: String,
    pub prefix: String,
    pub region: String,
    pub access_key: ApiKey,
    pub secret_key: ApiKey,
}

impl fmt::Debug for S3ArchiveConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3ArchiveConfig")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field("region", &self.region)
            .field("access_key", &self.access_key)
            .field("secret_key", &self.secret_key)
            .finish()
    }
}

impl S3ArchiveConfig {
    pub fn validate(&self) -> Result<(), S3Error> {
        if self.bucket.trim().is_empty() || self.bucket.contains('/') {
            return Err(S3Error::InvalidBucket);
        }
        let _ = extract_host(&self.endpoint)?;
        Ok(())
    }

    /// Monta o caminho canônico path-style (`/{bucket}/{prefix?}/{file_name}`).
    pub fn canonical_uri(&self, file_name: &str) -> String {
        let bucket = self.bucket.trim().trim_matches('/');
        let prefix = self.prefix.trim().trim_matches('/');
        let name = file_name.trim_start_matches('/');
        if prefix.is_empty() {
            format!("/{bucket}/{name}")
        } else {
            format!("/{bucket}/{prefix}/{name}")
        }
    }

    pub fn object_url(&self, file_name: &str) -> String {
        let base = self.endpoint.trim_end_matches('/');
        format!("{base}{}", self.canonical_uri(file_name))
    }
}

/// Headers assinados via AWS Signature V4 prontos para uma requisição `PUT` S3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedS3Headers {
    pub host: String,
    pub amz_date: String,
    pub content_sha256: String,
    pub authorization: String,
}

/// Assina uma requisição S3 (AWS Signature Version 4 / HMAC-SHA256 via `ring`).
pub fn sign_s3_request(
    config: &S3ArchiveConfig,
    method: &str,
    canonical_uri: &str,
    payload: &[u8],
    epoch_secs: i64,
) -> Result<SignedS3Headers, S3Error> {
    let host = extract_host(&config.endpoint)?;
    let (date_stamp, amz_date) = format_utc_amz_date(epoch_secs);
    let content_sha256 = sha256_hex(payload);

    let encoded_uri = uri_encode_path(canonical_uri);
    let canonical_headers =
        format!("host:{host}\nx-amz-content-sha256:{content_sha256}\nx-amz-date:{amz_date}\n");
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!(
        "{method}\n{encoded_uri}\n\n{canonical_headers}\n{signed_headers}\n{content_sha256}"
    );

    let credential_scope = format!("{date_stamp}/{}/s3/aws4_request", config.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_secret = format!("AWS4{}", config.secret_key.as_str());
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, config.region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
        config.access_key.as_str()
    );

    Ok(SignedS3Headers {
        host,
        amz_date,
        content_sha256,
        authorization,
    })
}

/// Cliente leve S3-compatible em Rust puro (sem SDK externo) com retry curto.
#[derive(Debug, Clone)]
pub struct S3Uploader {
    config: S3ArchiveConfig,
    client: reqwest::Client,
}

impl S3Uploader {
    pub fn new(config: S3ArchiveConfig) -> Result<Self, S3Error> {
        config.validate()?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()?;
        Ok(Self { config, client })
    }

    pub async fn upload_file(
        &self,
        local_path: &Path,
        remote_name: &str,
        content_type: &str,
    ) -> Result<(), S3Error> {
        let path = local_path.to_path_buf();
        let bytes = tokio::task::spawn_blocking(move || std::fs::read(&path))
            .await
            .map_err(|err| std::io::Error::other(err.to_string()))??;
        self.put_object(remote_name, bytes, content_type).await
    }

    pub async fn put_object(
        &self,
        remote_name: &str,
        payload: Vec<u8>,
        content_type: &str,
    ) -> Result<(), S3Error> {
        let url = self.config.object_url(remote_name);
        let canonical_uri = self.config.canonical_uri(remote_name);
        let backoffs = [Duration::from_millis(100), Duration::from_millis(300)];

        for attempt in 0..=backoffs.len() {
            let epoch_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
            let signed =
                sign_s3_request(&self.config, "PUT", &canonical_uri, &payload, epoch_secs)?;

            let resp = self
                .client
                .put(&url)
                .header(reqwest::header::HOST, &signed.host)
                .header("x-amz-date", &signed.amz_date)
                .header("x-amz-content-sha256", &signed.content_sha256)
                .header(reqwest::header::AUTHORIZATION, &signed.authorization)
                .header(reqwest::header::CONTENT_TYPE, content_type)
                .body(payload.clone())
                .send()
                .await;

            match resp {
                Ok(r) if r.status().is_success() => return Ok(()),
                Ok(r) if r.status().is_client_error() => {
                    let status = r.status().as_u16();
                    let body = r.text().await.unwrap_or_default();
                    return Err(S3Error::Rejected { status, body });
                }
                Ok(r) => {
                    if let Some(&delay) = backoffs.get(attempt) {
                        tokio::time::sleep(delay).await;
                    } else {
                        let status = r.status().as_u16();
                        let body = r.text().await.unwrap_or_default();
                        return Err(S3Error::Rejected { status, body });
                    }
                }
                Err(err) => {
                    if let Some(&delay) = backoffs.get(attempt) {
                        tokio::time::sleep(delay).await;
                    } else {
                        return Err(S3Error::Http(err));
                    }
                }
            }
        }
        Ok(())
    }
}

fn extract_host(endpoint: &str) -> Result<String, S3Error> {
    let trimmed = endpoint.trim();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .ok_or_else(|| S3Error::InvalidEndpoint(trimmed.to_owned()))?;
    let host = without_scheme.split('/').next().unwrap_or("").trim();
    if host.is_empty() {
        return Err(S3Error::InvalidEndpoint(trimmed.to_owned()));
    }
    Ok(host.to_owned())
}

fn sha256_hex(data: &[u8]) -> String {
    let hash = digest::digest(&digest::SHA256, data);
    hex_lower(hash.as_ref())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mac_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&mac_key, data);
    let mut out = [0_u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn uri_encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for &b in path.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Converte Unix epoch segundos para `(YYYYMMDD, YYYYMMDDTHHMMSSZ)` em UTC (algoritmo civil de Howard Hinnant).
pub(crate) fn format_utc_amz_date(epoch_secs: i64) -> (String, String) {
    let days = epoch_secs.div_euclid(86_400);
    let secs_of_day = epoch_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe.cast_signed() + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    let date_stamp = format!("{year:04}{m:02}{d:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
    (date_stamp, amz_date)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_utc_timestamps_including_leap_day() {
        // 2015-08-30T12:36:00Z (vetor clássico AWS SigV4)
        assert_eq!(
            format_utc_amz_date(1_440_938_160),
            ("20150830".to_owned(), "20150830T123600Z".to_owned())
        );
        // 2024-02-29T23:59:59Z (ano bissexto)
        assert_eq!(
            format_utc_amz_date(1_709_251_199),
            ("20240229".to_owned(), "20240229T235959Z".to_owned())
        );
    }

    #[test]
    fn signs_s3_put_request_deterministically_and_redacts_secrets_in_debug() {
        let cfg = S3ArchiveConfig {
            endpoint: "http://minio:9000/".to_owned(),
            bucket: "siftlog-archive".to_owned(),
            prefix: "/prod/".to_owned(),
            region: "us-east-1".to_owned(),
            access_key: ApiKey::new("minioadmin").unwrap(),
            secret_key: ApiKey::new("super_secret_minio_key").unwrap(),
        };

        assert!(!format!("{cfg:?}").contains("super_secret_minio_key"));
        assert_eq!(
            cfg.object_url("seg-000001.jsonl.gz"),
            "http://minio:9000/siftlog-archive/prod/seg-000001.jsonl.gz"
        );

        let signed = sign_s3_request(
            &cfg,
            "PUT",
            &cfg.canonical_uri("seg-000001.jsonl.gz"),
            b"hello-s3",
            1_700_000_000,
        )
        .unwrap();

        assert_eq!(signed.host, "minio:9000");
        assert_eq!(signed.amz_date, "20231114T221320Z");
        assert_eq!(signed.content_sha256.len(), 64);
        assert!(signed.authorization.starts_with(
            "AWS4-HMAC-SHA256 Credential=minioadmin/20231114/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="
        ));

        // Mesma entrada -> assinatura 100% determinística
        let signed2 = sign_s3_request(
            &cfg,
            "PUT",
            &cfg.canonical_uri("seg-000001.jsonl.gz"),
            b"hello-s3",
            1_700_000_000,
        )
        .unwrap();
        assert_eq!(signed, signed2);
    }

    #[test]
    fn validates_endpoint_and_bucket_and_handles_empty_payload_sha256() {
        let mut cfg = S3ArchiveConfig {
            endpoint: "http://minio:9000".to_owned(),
            bucket: "valid-bucket".to_owned(),
            prefix: String::new(),
            region: "us-east-1".to_owned(),
            access_key: ApiKey::new("ak").unwrap(),
            secret_key: ApiKey::new("sk").unwrap(),
        };
        assert!(cfg.validate().is_ok());

        let signed = sign_s3_request(&cfg, "PUT", "/valid-bucket/empty", b"", 0).unwrap();
        assert_eq!(
            signed.content_sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(signed.amz_date, "19700101T000000Z");

        cfg.bucket = "bad/bucket".to_owned();
        assert!(matches!(cfg.validate(), Err(S3Error::InvalidBucket)));

        cfg.bucket = "valid-bucket".to_owned();
        cfg.endpoint = "minio:9000".to_owned();
        assert!(matches!(cfg.validate(), Err(S3Error::InvalidEndpoint(_))));
    }
}
