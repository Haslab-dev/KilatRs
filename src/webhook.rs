//! Pure-Rust HMAC-SHA256 webhook signing, anti-replay verification, and KilatRS middleware.

use crate::context::Ctx;
use crate::middleware::{Middleware, Next};
use crate::response::{IntoResponse, Json};
use http::StatusCode;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

/// Errors returned by [`verify_webhook`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebhookError {
    MissingHeader,
    MalformedHeader,
    TimestampExpired,
    InvalidSignature,
}

impl fmt::Display for WebhookError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WebhookError::MissingHeader => f.write_str("missing webhook signature header"),
            WebhookError::MalformedHeader => f.write_str("malformed webhook signature header"),
            WebhookError::TimestampExpired => {
                f.write_str("webhook timestamp outside tolerance window")
            }
            WebhookError::InvalidSignature => f.write_str("invalid webhook signature"),
        }
    }
}

impl std::error::Error for WebhookError {}

/// Compute SHA-256 digest in pure Rust (FIPS 180-4).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64) * 8;
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() + 8) % 64 != 0 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Compute HMAC-SHA256 in pure Rust (RFC 2104).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner_buf = Vec::with_capacity(64 + data.len());
    inner_buf.extend_from_slice(&ipad);
    inner_buf.extend_from_slice(data);
    let inner_hash = sha256(&inner_buf);

    let mut outer_buf = Vec::with_capacity(64 + 32);
    outer_buf.extend_from_slice(&opad);
    outer_buf.extend_from_slice(&inner_hash);
    sha256(&outer_buf)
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

fn hex_decode_32(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Sign a webhook payload with timestamp `ts` (Unix seconds), returning `t=<ts>,v1=<hex>`.
pub fn sign_webhook(secret: &str, ts: u64, payload: &[u8]) -> String {
    let mut signed = format!("{ts}.").into_bytes();
    signed.extend_from_slice(payload);
    let mac = hmac_sha256(secret.as_bytes(), &signed);
    format!("t={ts},v1={}", hex_encode(&mac))
}

/// Verify a webhook signature header (`t=<ts>,v1=<hex>`) against `payload` with anti-replay
/// timestamp tolerance (`tolerance_secs`) and constant-time MAC comparison.
pub fn verify_webhook(
    secret: &str,
    sig_header: &str,
    payload: &[u8],
    tolerance_secs: u64,
) -> Result<(), WebhookError> {
    let mut timestamp: Option<u64> = None;
    let mut signatures: Vec<[u8; 32]> = Vec::new();

    for part in sig_header.split(',') {
        let part = part.trim();
        let Some((k, v)) = part.split_once('=') else {
            return Err(WebhookError::MalformedHeader);
        };
        match k.trim() {
            "t" => {
                let ts = v
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| WebhookError::MalformedHeader)?;
                timestamp = Some(ts);
            }
            "v1" => {
                if let Some(decoded) = hex_decode_32(v.trim()) {
                    signatures.push(decoded);
                } else {
                    return Err(WebhookError::InvalidSignature);
                }
            }
            _ => {}
        }
    }

    let ts = timestamp.ok_or(WebhookError::MalformedHeader)?;
    if signatures.is_empty() {
        return Err(WebhookError::MalformedHeader);
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if now.abs_diff(ts) > tolerance_secs {
        return Err(WebhookError::TimestampExpired);
    }

    let mut signed = format!("{ts}.").into_bytes();
    signed.extend_from_slice(payload);
    let expected = hmac_sha256(secret.as_bytes(), &signed);

    if signatures.iter().any(|sig| constant_time_eq(sig, &expected)) {
        Ok(())
    } else {
        Err(WebhookError::InvalidSignature)
    }
}

/// KilatRS middleware verifying incoming signed webhooks (`X-Kilat-Signature`,
/// `X-Webhook-Signature`, or `Stripe-Signature`) and restoring the body for downstream handlers.
pub fn webhook_verifier(secret: impl Into<String>, tolerance_secs: u64) -> Middleware {
    let secret = std::sync::Arc::new(secret.into());
    std::sync::Arc::new(move |mut ctx: Ctx, next: Next| {
        let secret = std::sync::Arc::clone(&secret);
        Box::pin(async move {
            let sig = ctx
                .header("x-kilat-signature")
                .or_else(|| ctx.header("x-webhook-signature"))
                .or_else(|| ctx.header("stripe-signature"))
                .map(|s| s.to_string());

            let Some(sig_header) = sig else {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({ "error": "missing webhook signature header" })),
                )
                    .into_response();
            };

            let body = match ctx.body_bytes().await {
                Ok(b) => b,
                Err(e) => return e.into_response(),
            };

            if let Err(err) = verify_webhook(&secret, &sig_header, &body, tolerance_secs) {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({ "error": err.to_string() })),
                )
                    .into_response();
            }

            ctx.restore_body(body);
            next.run(ctx).await
        })
    })
}
