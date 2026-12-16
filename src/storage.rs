//! Unified Object Storage: `ObjectStorage` trait, `LocalStorage` (tokio::fs),
//! and `S3Storage` with pure-Rust AWS SigV4 canonical signing & presigned URLs.

use crate::response::KilatError;
use crate::webhook::{hmac_sha256, sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Boxed future type for async [`ObjectStorage`] operations.
pub type StorageFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Metadata returned by `put` and `head`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectMeta {
    pub key: String,
    pub size: u64,
    pub content_type: Option<String>,
    pub etag: Option<String>,
}

/// Object storage error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageError {
    NotFound(String),
    InvalidKey(String),
    Io(String),
    Http(u16, String),
    Unsupported(String),
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StorageError::NotFound(k) => write!(f, "object not found: {k}"),
            StorageError::InvalidKey(k) => write!(f, "invalid object key: {k}"),
            StorageError::Io(e) => write!(f, "storage I/O error: {e}"),
            StorageError::Http(code, msg) => write!(f, "storage HTTP {code}: {msg}"),
            StorageError::Unsupported(msg) => write!(f, "unsupported storage operation: {msg}"),
        }
    }
}

impl std::error::Error for StorageError {}

impl From<StorageError> for KilatError {
    fn from(err: StorageError) -> Self {
        match err {
            StorageError::NotFound(_) => KilatError::not_found(err.to_string()),
            StorageError::InvalidKey(_) => KilatError::bad_request(err.to_string()),
            _ => KilatError::internal(err.to_string()),
        }
    }
}

/// Unified asynchronous object storage trait.
pub trait ObjectStorage: Send + Sync {
    fn put<'a>(
        &'a self,
        key: &'a str,
        data: Vec<u8>,
        content_type: Option<&'a str>,
    ) -> StorageFuture<'a, Result<ObjectMeta, StorageError>>;

    fn get<'a>(&'a self, key: &'a str) -> StorageFuture<'a, Result<Vec<u8>, StorageError>>;

    fn delete<'a>(&'a self, key: &'a str) -> StorageFuture<'a, Result<(), StorageError>>;

    fn head<'a>(&'a self, key: &'a str) -> StorageFuture<'a, Result<ObjectMeta, StorageError>>;

    fn presign_url<'a>(
        &'a self,
        method: &'a str,
        key: &'a str,
        expires_in: Duration,
    ) -> StorageFuture<'a, Result<String, StorageError>>;
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn sanitize_key(key: &str) -> Result<PathBuf, StorageError> {
    if key.is_empty() || key.contains('\0') {
        return Err(StorageError::InvalidKey(key.to_string()));
    }
    let rel = Path::new(key);
    let mut clean = PathBuf::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(StorageError::InvalidKey(format!(
                    "path traversal or root component in key '{key}'"
                )));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(StorageError::InvalidKey(key.to_string()));
    }
    Ok(clean)
}

// ============================================================================
// LocalStorage (`tokio::fs`)
// ============================================================================

/// Local filesystem [`ObjectStorage`] implementation using `tokio::fs`.
#[derive(Debug, Clone)]
pub struct LocalStorage {
    root: PathBuf,
    base_url: String,
    signing_secret: Vec<u8>,
}

impl LocalStorage {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            base_url: "http://localhost/storage".to_string(),
            signing_secret: b"kilatrs-local-storage-secret".to_vec(),
        }
    }

    pub fn with_presign_config(
        mut self,
        base_url: impl Into<String>,
        signing_secret: impl Into<Vec<u8>>,
    ) -> Self {
        self.base_url = base_url.into().trim_end_matches('/').to_string();
        self.signing_secret = signing_secret.into();
        self
    }

    fn resolve(&self, key: &str) -> Result<PathBuf, StorageError> {
        let rel = sanitize_key(key)?;
        Ok(self.root.join(rel))
    }
}

impl ObjectStorage for LocalStorage {
    fn put<'a>(
        &'a self,
        key: &'a str,
        data: Vec<u8>,
        content_type: Option<&'a str>,
    ) -> StorageFuture<'a, Result<ObjectMeta, StorageError>> {
        let content_type = content_type.map(|s| s.to_string());
        Box::pin(async move {
            let path = self.resolve(key)?;
            if let Some(parent) = path.parent() {
                tokio::fs::create_dir_all(parent)
                    .await
                    .map_err(|e| StorageError::Io(e.to_string()))?;
            }
            let size = data.len() as u64;
            let etag = hex_encode(&sha256(&data));
            tokio::fs::write(&path, &data)
                .await
                .map_err(|e| StorageError::Io(e.to_string()))?;
            Ok(ObjectMeta {
                key: key.to_string(),
                size,
                content_type,
                etag: Some(etag),
            })
        })
    }

    fn get<'a>(&'a self, key: &'a str) -> StorageFuture<'a, Result<Vec<u8>, StorageError>> {
        Box::pin(async move {
            let path = self.resolve(key)?;
            match tokio::fs::read(&path).await {
                Ok(bytes) => Ok(bytes),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    Err(StorageError::NotFound(key.to_string()))
                }
                Err(e) => Err(StorageError::Io(e.to_string())),
            }
        })
    }

    fn delete<'a>(&'a self, key: &'a str) -> StorageFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            let path = self.resolve(key)?;
            match tokio::fs::remove_file(&path).await {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    Err(StorageError::NotFound(key.to_string()))
                }
                Err(e) => Err(StorageError::Io(e.to_string())),
            }
        })
    }

    fn head<'a>(&'a self, key: &'a str) -> StorageFuture<'a, Result<ObjectMeta, StorageError>> {
        Box::pin(async move {
            let path = self.resolve(key)?;
            let meta = match tokio::fs::metadata(&path).await {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(StorageError::NotFound(key.to_string()));
                }
                Err(e) => return Err(StorageError::Io(e.to_string())),
            };
            Ok(ObjectMeta {
                key: key.to_string(),
                size: meta.len(),
                content_type: None,
                etag: None,
            })
        })
    }

    fn presign_url<'a>(
        &'a self,
        method: &'a str,
        key: &'a str,
        expires_in: Duration,
    ) -> StorageFuture<'a, Result<String, StorageError>> {
        Box::pin(async move {
            let _ = sanitize_key(key)?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let exp = now.saturating_add(expires_in.as_secs());
            let canonical = format!("{}:{key}:{exp}", method.to_uppercase());
            let sig = hex_encode(&hmac_sha256(&self.signing_secret, canonical.as_bytes()));
            let clean_key = key.trim_start_matches('/');
            Ok(format!(
                "{}/{clean_key}?expires={exp}&sig={sig}",
                self.base_url
            ))
        })
    }
}

// ============================================================================
// S3Storage (Pure-Rust AWS SigV4 + S3/R2/MinIO compatible)
// ============================================================================

/// Configuration for [`S3Storage`] (compatible with AWS S3, Cloudflare R2, and MinIO).
#[derive(Debug, Clone)]
pub struct S3Config {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
    pub force_path_style: bool,
}

impl S3Config {
    pub fn new(
        endpoint: impl Into<String>,
        bucket: impl Into<String>,
        region: impl Into<String>,
        access_key: impl Into<String>,
        secret_key: impl Into<String>,
    ) -> Self {
        Self {
            endpoint: endpoint.into().trim_end_matches('/').to_string(),
            bucket: bucket.into(),
            region: region.into(),
            access_key: access_key.into(),
            secret_key: secret_key.into(),
            force_path_style: true,
        }
    }
}

/// Signed SigV4 headers produced by [`S3Storage::sign_request_at`].
#[derive(Debug, Clone)]
pub struct SigV4Headers {
    pub authorization: String,
    pub x_amz_date: String,
    pub x_amz_content_sha256: String,
    pub host: String,
    pub canonical_request: String,
    pub string_to_sign: String,
    pub signature: String,
}

/// S3-compatible object storage client with pure-Rust AWS SigV4 signing.
#[derive(Debug, Clone)]
pub struct S3Storage {
    config: S3Config,
}

impl S3Storage {
    pub fn new(config: S3Config) -> Self {
        Self { config }
    }

    /// Format a `SystemTime` as `(YYYYMMDD, YYYYMMDDTHHMMSSZ)` in UTC.
    pub fn format_amz_date(time: SystemTime) -> (String, String) {
        let secs = time
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let days = (secs / 86_400) as i64;
        let rem = secs % 86_400;
        let hour = rem / 3_600;
        let min = (rem % 3_600) / 60;
        let sec = rem % 60;

        // Howard Hinnant civil-from-days algorithm
        let z = days + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = (z - era * 146_097) as u64;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
        let y = (yoe as i64) + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = if m <= 2 { y + 1 } else { y };

        let date_stamp = format!("{y:04}{m:02}{d:02}");
        let amz_date = format!("{date_stamp}T{hour:02}{min:02}{sec:02}Z");
        (date_stamp, amz_date)
    }

    fn uri_encode(input: &str, encode_slash: bool) -> String {
        let mut out = String::with_capacity(input.len());
        for b in input.bytes() {
            let is_unreserved =
                b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
            if is_unreserved || (!encode_slash && b == b'/') {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{:02X}", b));
            }
        }
        out
    }

    fn parse_endpoint(&self) -> Result<(&str, &str, String), StorageError> {
        let (scheme, rest) = if let Some(r) = self.config.endpoint.strip_prefix("https://") {
            ("https", r)
        } else if let Some(r) = self.config.endpoint.strip_prefix("http://") {
            ("http", r)
        } else {
            return Err(StorageError::Unsupported(format!(
                "invalid S3 endpoint scheme: {}",
                self.config.endpoint
            )));
        };
        let host_port = rest.split('/').next().unwrap_or(rest);
        let host = if self.config.force_path_style {
            host_port.to_string()
        } else {
            format!("{}.{}", self.config.bucket, host_port)
        };
        Ok((scheme, host_port, host))
    }

    fn object_path(&self, key: &str) -> String {
        let clean = key.trim_start_matches('/');
        if self.config.force_path_style {
            format!("/{}/{clean}", self.config.bucket)
        } else {
            format!("/{clean}")
        }
    }

    /// Derive the AWS SigV4 signing key (`kSigning`).
    pub fn derive_signing_key(
        secret_key: &str,
        date_stamp: &str,
        region: &str,
        service: &str,
    ) -> [u8; 32] {
        let k_secret = format!("AWS4{secret_key}");
        let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
        let k_region = hmac_sha256(&k_date, region.as_bytes());
        let k_service = hmac_sha256(&k_region, service.as_bytes());
        hmac_sha256(&k_service, b"aws4_request")
    }

    /// Sign an S3 request using AWS SigV4 at the given `SystemTime`.
    pub fn sign_request_at(
        &self,
        method: &str,
        key: &str,
        payload: &[u8],
        extra_headers: &[(&str, &str)],
        now: SystemTime,
    ) -> Result<SigV4Headers, StorageError> {
        let _ = sanitize_key(key)?;
        let (_, _, host) = self.parse_endpoint()?;
        let (date_stamp, amz_date) = Self::format_amz_date(now);
        let payload_hash = hex_encode(&sha256(payload));
        let canonical_uri = Self::uri_encode(&self.object_path(key), false);

        let mut hdrs: BTreeMap<String, String> = BTreeMap::new();
        hdrs.insert("host".to_string(), host.clone());
        hdrs.insert("x-amz-content-sha256".to_string(), payload_hash.clone());
        hdrs.insert("x-amz-date".to_string(), amz_date.clone());
        for (k, v) in extra_headers {
            hdrs.insert(k.to_ascii_lowercase(), v.trim().to_string());
        }

        let mut canonical_headers = String::new();
        let mut signed_keys = Vec::with_capacity(hdrs.len());
        for (k, v) in &hdrs {
            canonical_headers.push_str(&format!("{k}:{v}\n"));
            signed_keys.push(k.as_str());
        }
        let signed_headers = signed_keys.join(";");

        let canonical_request = format!(
            "{}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}",
            method.to_uppercase()
        );

        let scope = format!("{date_stamp}/{}/s3/aws4_request", self.config.region);
        let canonical_hash = hex_encode(&sha256(canonical_request.as_bytes()));
        let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canonical_hash}");

        let signing_key = Self::derive_signing_key(
            &self.config.secret_key,
            &date_stamp,
            &self.config.region,
            "s3",
        );
        let signature = hex_encode(&hmac_sha256(&signing_key, string_to_sign.as_bytes()));
        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
            self.config.access_key
        );

        Ok(SigV4Headers {
            authorization,
            x_amz_date: amz_date,
            x_amz_content_sha256: payload_hash,
            host,
            canonical_request,
            string_to_sign,
            signature,
        })
    }

    /// Generate a SigV4 presigned URL at the given `SystemTime`.
    pub fn presign_url_at(
        &self,
        method: &str,
        key: &str,
        expires_in: Duration,
        now: SystemTime,
    ) -> Result<String, StorageError> {
        let _ = sanitize_key(key)?;
        let (scheme, _, host) = self.parse_endpoint()?;
        let (date_stamp, amz_date) = Self::format_amz_date(now);
        let scope = format!("{date_stamp}/{}/s3/aws4_request", self.config.region);
        let credential = format!("{}/{scope}", self.config.access_key);
        let expires_secs = expires_in.as_secs().max(1).to_string();
        let canonical_uri = Self::uri_encode(&self.object_path(key), false);

        let mut qparams: BTreeMap<&str, String> = BTreeMap::new();
        qparams.insert("X-Amz-Algorithm", "AWS4-HMAC-SHA256".to_string());
        qparams.insert("X-Amz-Credential", credential);
        qparams.insert("X-Amz-Date", amz_date.clone());
        qparams.insert("X-Amz-Expires", expires_secs);
        qparams.insert("X-Amz-SignedHeaders", "host".to_string());

        let canonical_query = qparams
            .iter()
            .map(|(k, v)| format!("{}={}", Self::uri_encode(k, true), Self::uri_encode(v, true)))
            .collect::<Vec<_>>()
            .join("&");

        let canonical_headers = format!("host:{host}\n");
        let canonical_request = format!(
            "{}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\nhost\nUNSIGNED-PAYLOAD",
            method.to_uppercase()
        );

        let canonical_hash = hex_encode(&sha256(canonical_request.as_bytes()));
        let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canonical_hash}");
        let signing_key = Self::derive_signing_key(
            &self.config.secret_key,
            &date_stamp,
            &self.config.region,
            "s3",
        );
        let signature = hex_encode(&hmac_sha256(&signing_key, string_to_sign.as_bytes()));

        Ok(format!(
            "{scheme}://{host}{canonical_uri}?{canonical_query}&X-Amz-Signature={signature}"
        ))
    }

    async fn send_http(
        &self,
        method: &str,
        key: &str,
        body: &[u8],
        content_type: Option<&str>,
    ) -> Result<(u16, BTreeMap<String, String>, Vec<u8>), StorageError> {
        let (scheme, host_port, _) = self.parse_endpoint()?;
        if scheme != "http" {
            return Err(StorageError::Unsupported(
                "S3Storage direct HTTP transport supports http:// endpoints; use presign_url for external HTTPS clients".into(),
            ));
        }
        let mut extra = Vec::new();
        if let Some(ct) = content_type {
            extra.push(("content-type", ct));
        }
        let sig = self.sign_request_at(method, key, body, &extra, SystemTime::now())?;
        let path = Self::uri_encode(&self.object_path(key), false);

        let mut req = format!(
            "{} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: {}\r\nx-amz-date: {}\r\nx-amz-content-sha256: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
            method.to_uppercase(),
            sig.host,
            sig.authorization,
            sig.x_amz_date,
            sig.x_amz_content_sha256,
            body.len()
        );
        if let Some(ct) = content_type {
            req.push_str(&format!("Content-Type: {ct}\r\n"));
        }
        req.push_str("\r\n");

        let mut stream = TcpStream::connect(host_port)
            .await
            .map_err(|e| StorageError::Io(e.to_string()))?;
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| StorageError::Io(e.to_string()))?;
        if !body.is_empty() {
            stream
                .write_all(body)
                .await
                .map_err(|e| StorageError::Io(e.to_string()))?;
        }
        stream
            .flush()
            .await
            .map_err(|e| StorageError::Io(e.to_string()))?;

        let mut raw = Vec::new();
        stream
            .read_to_end(&mut raw)
            .await
            .map_err(|e| StorageError::Io(e.to_string()))?;

        let hdr_end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| StorageError::Io("malformed HTTP response from S3".into()))?;
        let head_str = String::from_utf8_lossy(&raw[..hdr_end]);
        let mut lines = head_str.lines();
        let status_line = lines.next().unwrap_or("");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(500);

        let mut resp_headers = BTreeMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                resp_headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        let resp_body = raw[hdr_end + 4..].to_vec();
        Ok((status, resp_headers, resp_body))
    }
}

impl ObjectStorage for S3Storage {
    fn put<'a>(
        &'a self,
        key: &'a str,
        data: Vec<u8>,
        content_type: Option<&'a str>,
    ) -> StorageFuture<'a, Result<ObjectMeta, StorageError>> {
        let ct_owned = content_type.map(|s| s.to_string());
        Box::pin(async move {
            let size = data.len() as u64;
            let (status, hdrs, resp_body) = self
                .send_http("PUT", key, &data, ct_owned.as_deref())
                .await?;
            if !(200..300).contains(&status) {
                return Err(StorageError::Http(
                    status,
                    String::from_utf8_lossy(&resp_body).to_string(),
                ));
            }
            let etag = hdrs
                .get("etag")
                .map(|s| s.trim_matches('"').to_string())
                .or_else(|| Some(hex_encode(&sha256(&data))));
            Ok(ObjectMeta {
                key: key.to_string(),
                size,
                content_type: ct_owned,
                etag,
            })
        })
    }

    fn get<'a>(&'a self, key: &'a str) -> StorageFuture<'a, Result<Vec<u8>, StorageError>> {
        Box::pin(async move {
            let (status, _, body) = self.send_http("GET", key, &[], None).await?;
            if status == 404 {
                return Err(StorageError::NotFound(key.to_string()));
            }
            if !(200..300).contains(&status) {
                return Err(StorageError::Http(
                    status,
                    String::from_utf8_lossy(&body).to_string(),
                ));
            }
            Ok(body)
        })
    }

    fn delete<'a>(&'a self, key: &'a str) -> StorageFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            let (status, _, body) = self.send_http("DELETE", key, &[], None).await?;
            if status == 404 {
                return Err(StorageError::NotFound(key.to_string()));
            }
            if !(200..300).contains(&status) {
                return Err(StorageError::Http(
                    status,
                    String::from_utf8_lossy(&body).to_string(),
                ));
            }
            Ok(())
        })
    }

    fn head<'a>(&'a self, key: &'a str) -> StorageFuture<'a, Result<ObjectMeta, StorageError>> {
        Box::pin(async move {
            let (status, hdrs, body) = self.send_http("HEAD", key, &[], None).await?;
            if status == 404 {
                return Err(StorageError::NotFound(key.to_string()));
            }
            if !(200..300).contains(&status) {
                return Err(StorageError::Http(
                    status,
                    String::from_utf8_lossy(&body).to_string(),
                ));
            }
            let size = hdrs
                .get("content-length")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let content_type = hdrs.get("content-type").cloned();
            let etag = hdrs.get("etag").map(|s| s.trim_matches('"').to_string());
            Ok(ObjectMeta {
                key: key.to_string(),
                size,
                content_type,
                etag,
            })
        })
    }

    fn presign_url<'a>(
        &'a self,
        method: &'a str,
        key: &'a str,
        expires_in: Duration,
    ) -> StorageFuture<'a, Result<String, StorageError>> {
        Box::pin(async move { self.presign_url_at(method, key, expires_in, SystemTime::now()) })
    }
}
