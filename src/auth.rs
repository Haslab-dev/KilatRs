//! Auth & Identity Suite: OAuth2 + PKCE (S256), JWKS cache & JWT verifier,
//! RBAC middleware (`require_role`, `require_permission`), and refresh token rotation with reuse detection.

use crate::context::Ctx;
use crate::middleware::{Middleware, Next};
use crate::response::{IntoResponse, Json, KilatError};
use crate::store::Store;
use crate::webhook::{hmac_sha256, sha256};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static TOKEN_SEQ: AtomicU64 = AtomicU64::new(1);

/// Authentication / authorization error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    InvalidToken(String),
    TokenExpired,
    TokenNotYetValid,
    InvalidSignature,
    TokenReused,
    MissingKey(String),
    StoreFailure(String),
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthError::InvalidToken(msg) => write!(f, "invalid token: {msg}"),
            AuthError::TokenExpired => f.write_str("token expired"),
            AuthError::TokenNotYetValid => f.write_str("token not yet valid"),
            AuthError::InvalidSignature => f.write_str("invalid token signature"),
            AuthError::TokenReused => f.write_str("refresh token reuse detected; family revoked"),
            AuthError::MissingKey(kid) => write!(f, "missing JWK for kid '{kid}'"),
            AuthError::StoreFailure(msg) => write!(f, "auth store error: {msg}"),
        }
    }
}

impl std::error::Error for AuthError {}

impl From<AuthError> for KilatError {
    fn from(err: AuthError) -> Self {
        KilatError::new(StatusCode::UNAUTHORIZED, err.to_string())
    }
}

// ============================================================================
// Pure-Rust Base64URL (RFC 4648 §5, unpadded) & Token Entropy Helper
// ============================================================================

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encode bytes using unpadded Base64URL.
pub fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64URL_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(B64URL_ALPHABET[(n & 0x3f) as usize] as char);
        }
    }
    out
}

/// Decode unpadded (or padded) Base64URL string.
pub fn base64url_decode(input: &str) -> Result<Vec<u8>, AuthError> {
    let s = input.trim_end_matches('=');
    let mut vals = Vec::with_capacity(s.len());
    for &b in s.as_bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return Err(AuthError::InvalidToken("invalid base64url character".into())),
        };
        vals.push(v);
    }

    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    for chunk in vals.chunks(4) {
        if chunk.len() < 2 {
            return Err(AuthError::InvalidToken("truncated base64url block".into()));
        }
        let n0 = (chunk[0] as u32) << 18;
        let n1 = (chunk[1] as u32) << 12;
        let n2 = if chunk.len() > 2 {
            (chunk[2] as u32) << 6
        } else {
            0
        };
        let n3 = if chunk.len() > 3 {
            chunk[3] as u32
        } else {
            0
        };
        let n = n0 | n1 | n2 | n3;
        out.push(((n >> 16) & 0xff) as u8);
        if chunk.len() > 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if chunk.len() > 3 {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

fn generate_opaque_token(prefix: &str) -> String {
    let seq = TOKEN_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seed = format!("{prefix}:{seq}:{nanos}");
    let d1 = sha256(seed.as_bytes());
    let d2 = sha256(&d1);
    let mut combined = [0u8; 48];
    combined[..32].copy_from_slice(&d1);
    combined[32..].copy_from_slice(&d2[..16]);
    base64url_encode(&combined)
}

fn constant_time_eq_slice(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

// ============================================================================
// OAuth2 + PKCE (RFC 7636)
// ============================================================================

/// PKCE code verifier and S256 challenge pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PkceChallenge {
    pub code_verifier: String,
    pub code_challenge: String,
    pub method: String,
}

/// Generate a pure-Rust PKCE S256 challenge using SHA-256 + Base64URL.
pub fn generate_pkce() -> PkceChallenge {
    let code_verifier = generate_opaque_token("pkce");
    let digest = sha256(code_verifier.as_bytes());
    let code_challenge = base64url_encode(&digest);
    PkceChallenge {
        code_verifier,
        code_challenge,
        method: "S256".to_string(),
    }
}

/// OAuth2 client configuration with provider presets and authorization URL builder.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuth2Config {
    pub client_id: String,
    pub client_secret: String,
    pub auth_endpoint: String,
    pub token_endpoint: String,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
}

impl OAuth2Config {
    pub fn new(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        auth_endpoint: impl Into<String>,
        token_endpoint: impl Into<String>,
        redirect_uri: impl Into<String>,
        scopes: Vec<String>,
    ) -> Self {
        Self {
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            auth_endpoint: auth_endpoint.into(),
            token_endpoint: token_endpoint.into(),
            redirect_uri: redirect_uri.into(),
            scopes,
        }
    }

    /// Google OAuth2 / OIDC preset.
    pub fn google(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_uri: impl Into<String>,
    ) -> Self {
        Self::new(
            client_id,
            client_secret,
            "https://accounts.google.com/o/oauth2/v2/auth",
            "https://oauth2.googleapis.com/token",
            redirect_uri,
            vec!["openid".into(), "email".into(), "profile".into()],
        )
    }

    /// GitHub OAuth2 preset.
    pub fn github(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_uri: impl Into<String>,
    ) -> Self {
        Self::new(
            client_id,
            client_secret,
            "https://github.com/login/oauth/authorize",
            "https://github.com/login/oauth/access_token",
            redirect_uri,
            vec!["read:user".into(), "user:email".into()],
        )
    }

    /// Microsoft Entra ID (Azure AD) OAuth2 preset.
    pub fn microsoft(
        tenant: impl AsRef<str>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_uri: impl Into<String>,
    ) -> Self {
        let t = tenant.as_ref();
        Self::new(
            client_id,
            client_secret,
            format!("https://login.microsoftonline.com/{t}/oauth2/v2.0/authorize"),
            format!("https://login.microsoftonline.com/{t}/oauth2/v2.0/token"),
            redirect_uri,
            vec!["openid".into(), "profile".into(), "email".into()],
        )
    }

    /// Keycloak OIDC preset.
    pub fn keycloak(
        base_url: impl AsRef<str>,
        realm: impl AsRef<str>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_uri: impl Into<String>,
    ) -> Self {
        let base = base_url.as_ref().trim_end_matches('/');
        let realm = realm.as_ref();
        Self::new(
            client_id,
            client_secret,
            format!("{base}/realms/{realm}/protocol/openid-connect/auth"),
            format!("{base}/realms/{realm}/protocol/openid-connect/token"),
            redirect_uri,
            vec!["openid".into(), "profile".into(), "email".into()],
        )
    }

    /// Build the full authorization URL with `state` and optional PKCE challenge.
    pub fn auth_url(&self, state: &str, pkce: Option<&PkceChallenge>) -> String {
        let scope = self.scopes.join(" ");
        let mut params: Vec<(&str, &str)> = vec![
            ("response_type", "code"),
            ("client_id", &self.client_id),
            ("redirect_uri", &self.redirect_uri),
            ("scope", &scope),
            ("state", state),
        ];
        if let Some(p) = pkce {
            params.push(("code_challenge", &p.code_challenge));
            params.push(("code_challenge_method", &p.method));
        }
        let query = serde_urlencoded::to_string(&params).unwrap_or_default();
        let sep = if self.auth_endpoint.contains('?') {
            "&"
        } else {
            "?"
        };
        format!("{}{sep}{query}", self.auth_endpoint)
    }
}

// ============================================================================
// JWKS Cache & JWT Verifier (HS256 / JWKS)
// ============================================================================

/// JSON Web Key representation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Jwk {
    pub kid: String,
    pub kty: String,
    #[serde(default)]
    pub alg: Option<String>,
    #[serde(rename = "use", default)]
    pub use_: Option<String>,
    /// Symmetric key material (Base64URL) for `kty = "oct"` / HS256.
    #[serde(default)]
    pub k: Option<String>,
    #[serde(default)]
    pub n: Option<String>,
    #[serde(default)]
    pub e: Option<String>,
}

/// JSON Web Key Set (`{ "keys": [...] }`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct JwkSet {
    pub keys: Vec<Jwk>,
}

/// Store-backed JWKS cache with configurable TTL.
#[derive(Clone)]
pub struct JwksCache {
    store: Arc<dyn Store>,
    ttl: Duration,
    prefix: String,
}

impl JwksCache {
    pub fn new(store: Arc<dyn Store>, ttl: Duration) -> Self {
        Self {
            store,
            ttl,
            prefix: "jwks:".to_string(),
        }
    }

    pub async fn put_jwks(&self, issuer: &str, jwks: &JwkSet) -> Result<(), AuthError> {
        let key = format!("{}{}", self.prefix, issuer);
        let bytes =
            serde_json::to_vec(jwks).map_err(|e| AuthError::StoreFailure(e.to_string()))?;
        self.store
            .set(&key, bytes, Some(self.ttl))
            .await
            .map_err(|e| AuthError::StoreFailure(e.0))
    }

    pub async fn get_jwks(&self, issuer: &str) -> Result<Option<JwkSet>, AuthError> {
        let key = format!("{}{}", self.prefix, issuer);
        let Some(bytes) = self
            .store
            .get(&key)
            .await
            .map_err(|e| AuthError::StoreFailure(e.0))?
        else {
            return Ok(None);
        };
        let jwks = serde_json::from_slice(&bytes)
            .map_err(|e| AuthError::StoreFailure(e.to_string()))?;
        Ok(Some(jwks))
    }

    pub async fn get_key(&self, issuer: &str, kid: &str) -> Result<Option<Jwk>, AuthError> {
        let Some(set) = self.get_jwks(issuer).await? else {
            return Ok(None);
        };
        Ok(set.keys.into_iter().find(|k| k.kid == kid))
    }
}

/// JWT Header.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtHeader {
    pub alg: String,
    #[serde(default)]
    pub typ: Option<String>,
    #[serde(default)]
    pub kid: Option<String>,
}

/// JWT Claims payload.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JwtClaims {
    pub sub: String,
    #[serde(default)]
    pub iss: Option<String>,
    #[serde(default)]
    pub aud: Option<String>,
    #[serde(default)]
    pub exp: Option<u64>,
    #[serde(default)]
    pub nbf: Option<u64>,
    #[serde(default)]
    pub iat: Option<u64>,
    #[serde(default)]
    pub jti: Option<String>,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}

/// Validation options for JWT verification.
#[derive(Debug, Clone, Default)]
pub struct JwtVerifyOptions {
    pub expected_iss: Option<String>,
    pub expected_aud: Option<String>,
    pub leeway_secs: u64,
}

/// Sign a `JwtClaims` payload with HS256.
pub fn sign_jwt_hs256(
    claims: &JwtClaims,
    secret: &[u8],
    kid: Option<&str>,
) -> Result<String, AuthError> {
    let header = JwtHeader {
        alg: "HS256".to_string(),
        typ: Some("JWT".to_string()),
        kid: kid.map(|s| s.to_string()),
    };
    let h_json =
        serde_json::to_vec(&header).map_err(|e| AuthError::InvalidToken(e.to_string()))?;
    let c_json =
        serde_json::to_vec(claims).map_err(|e| AuthError::InvalidToken(e.to_string()))?;

    let signing_input = format!("{}.{}", base64url_encode(&h_json), base64url_encode(&c_json));
    let sig = hmac_sha256(secret, signing_input.as_bytes());
    Ok(format!("{signing_input}.{}", base64url_encode(&sig)))
}

fn decode_jwt_parts(token: &str) -> Result<(JwtHeader, JwtClaims, &str, Vec<u8>), AuthError> {
    let mut parts = token.split('.');
    let h_b64 = parts
        .next()
        .ok_or_else(|| AuthError::InvalidToken("missing header".into()))?;
    let c_b64 = parts
        .next()
        .ok_or_else(|| AuthError::InvalidToken("missing claims".into()))?;
    let s_b64 = parts
        .next()
        .ok_or_else(|| AuthError::InvalidToken("missing signature".into()))?;
    if parts.next().is_some() {
        return Err(AuthError::InvalidToken("unexpected extra JWT segments".into()));
    }

    let h_bytes = base64url_decode(h_b64)?;
    let c_bytes = base64url_decode(c_b64)?;
    let sig_bytes = base64url_decode(s_b64)?;

    let header: JwtHeader = serde_json::from_slice(&h_bytes)
        .map_err(|e| AuthError::InvalidToken(format!("malformed header: {e}")))?;
    let claims: JwtClaims = serde_json::from_slice(&c_bytes)
        .map_err(|e| AuthError::InvalidToken(format!("malformed claims: {e}")))?;

    let signed_len = h_b64.len() + 1 + c_b64.len();
    let signing_input = &token[..signed_len];
    Ok((header, claims, signing_input, sig_bytes))
}

fn validate_claims(claims: &JwtClaims, options: &JwtVerifyOptions) -> Result<(), AuthError> {
    let now = now_unix_secs();
    if let Some(exp) = claims.exp {
        if now > exp.saturating_add(options.leeway_secs) {
            return Err(AuthError::TokenExpired);
        }
    }
    if let Some(nbf) = claims.nbf {
        if now.saturating_add(options.leeway_secs) < nbf {
            return Err(AuthError::TokenNotYetValid);
        }
    }
    if let Some(ref expected_iss) = options.expected_iss {
        if claims.iss.as_deref() != Some(expected_iss.as_str()) {
            return Err(AuthError::InvalidToken("issuer mismatch".into()));
        }
    }
    if let Some(ref expected_aud) = options.expected_aud {
        if claims.aud.as_deref() != Some(expected_aud.as_str()) {
            return Err(AuthError::InvalidToken("audience mismatch".into()));
        }
    }
    Ok(())
}

/// Verify an HS256 JWT token using `secret` and `options`.
pub fn verify_jwt_hs256(
    token: &str,
    secret: &[u8],
    options: &JwtVerifyOptions,
) -> Result<JwtClaims, AuthError> {
    let (header, claims, signing_input, sig) = decode_jwt_parts(token)?;
    if header.alg != "HS256" {
        return Err(AuthError::InvalidToken(format!(
            "unsupported alg '{}'",
            header.alg
        )));
    }
    let expected = hmac_sha256(secret, signing_input.as_bytes());
    if !constant_time_eq_slice(&sig, &expected) {
        return Err(AuthError::InvalidSignature);
    }
    validate_claims(&claims, options)?;
    Ok(claims)
}

/// Verify a JWT using keys cached in [`JwksCache`] for `issuer`.
pub async fn verify_jwt_with_jwks(
    token: &str,
    issuer: &str,
    jwks_cache: &JwksCache,
    options: &JwtVerifyOptions,
) -> Result<JwtClaims, AuthError> {
    let (header, claims, signing_input, sig) = decode_jwt_parts(token)?;
    let kid = header
        .kid
        .as_deref()
        .ok_or_else(|| AuthError::InvalidToken("missing kid in JWT header".into()))?;
    let jwk = jwks_cache
        .get_key(issuer, kid)
        .await?
        .ok_or_else(|| AuthError::MissingKey(kid.to_string()))?;

    if header.alg != "HS256" {
        return Err(AuthError::InvalidToken(format!(
            "unsupported alg '{}'",
            header.alg
        )));
    }
    let k_b64 = jwk
        .k
        .as_deref()
        .ok_or_else(|| AuthError::InvalidToken("JWK missing symmetric key 'k'".into()))?;
    let secret = base64url_decode(k_b64)?;
    let expected = hmac_sha256(&secret, signing_input.as_bytes());
    if !constant_time_eq_slice(&sig, &expected) {
        return Err(AuthError::InvalidSignature);
    }
    validate_claims(&claims, options)?;
    Ok(claims)
}

// ============================================================================
// RBAC Middleware & Identity
// ============================================================================

/// Authenticated identity stored in `ctx.extensions`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthIdentity {
    pub subject: String,
    pub roles: Vec<String>,
    pub permissions: Vec<String>,
    pub claims: Option<JwtClaims>,
}

impl AuthIdentity {
    pub fn new(subject: impl Into<String>) -> Self {
        Self {
            subject: subject.into(),
            roles: Vec::new(),
            permissions: Vec::new(),
            claims: None,
        }
    }

    pub fn with_roles<I, S>(mut self, roles: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.roles = roles.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_permissions<I, S>(mut self, perms: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.permissions = perms.into_iter().map(Into::into).collect();
        self
    }
}

/// Middleware that extracts a `Bearer <jwt>` token, verifies it with HS256,
/// and stores [`AuthIdentity`] in `ctx.extensions`.
pub fn jwt_auth(secret: Vec<u8>, options: JwtVerifyOptions) -> Middleware {
    let secret = Arc::new(secret);
    let options = Arc::new(options);
    Arc::new(move |mut ctx: Ctx, next: Next| {
        let secret = secret.clone();
        let options = options.clone();
        Box::pin(async move {
            let auth_hdr = ctx
                .header("authorization")
                .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")));
            let Some(token) = auth_hdr else {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({"error": "missing bearer token"})),
                )
                    .into_response();
            };
            match verify_jwt_hs256(token.trim(), &secret, &options) {
                Ok(claims) => {
                    let identity = AuthIdentity {
                        subject: claims.sub.clone(),
                        roles: claims.roles.clone(),
                        permissions: claims.permissions.clone(),
                        claims: Some(claims),
                    };
                    ctx.extensions.insert(identity);
                    next.run(ctx).await
                }
                Err(e) => (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({"error": e.to_string()})),
                )
                    .into_response(),
            }
        })
    })
}

/// RBAC middleware requiring the [`AuthIdentity`] in `ctx.extensions` to hold at least one
/// of `roles`. Returns `401` if unauthenticated, `403` if forbidden.
pub fn require_role<I, S>(roles: I) -> Middleware
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let required: Arc<Vec<String>> = Arc::new(roles.into_iter().map(Into::into).collect());
    Arc::new(move |ctx: Ctx, next: Next| {
        let required = required.clone();
        Box::pin(async move {
            let Some(identity) = ctx.extensions.get::<AuthIdentity>() else {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({"error": "authentication required"})),
                )
                    .into_response();
            };
            if required.is_empty() || required.iter().any(|r| identity.roles.contains(r)) {
                next.run(ctx).await
            } else {
                (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({"error": "insufficient role"})),
                )
                    .into_response()
            }
        })
    })
}

/// RBAC middleware requiring the [`AuthIdentity`] in `ctx.extensions` to hold ALL
/// permissions in `perms`. Returns `401` if unauthenticated, `403` if forbidden.
pub fn require_permission<I, S>(perms: I) -> Middleware
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let required: Arc<Vec<String>> = Arc::new(perms.into_iter().map(Into::into).collect());
    Arc::new(move |ctx: Ctx, next: Next| {
        let required = required.clone();
        Box::pin(async move {
            let Some(identity) = ctx.extensions.get::<AuthIdentity>() else {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({"error": "authentication required"})),
                )
                    .into_response();
            };
            if required
                .iter()
                .all(|p| identity.permissions.contains(p))
            {
                next.run(ctx).await
            } else {
                (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({"error": "insufficient permissions"})),
                )
                    .into_response()
            }
        })
    })
}

// ============================================================================
// RefreshTokenManager with Rotation & Reuse Detection
// ============================================================================

/// Issued refresh token pair.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RefreshTokenPair {
    pub token: String,
    pub family_id: String,
    pub subject: String,
    pub generation: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredRefreshToken {
    family_id: String,
    subject: String,
    generation: u64,
    used: bool,
}

/// Store-backed refresh token manager with single-use rotation and family-wide reuse detection.
#[derive(Clone)]
pub struct RefreshTokenManager {
    store: Arc<dyn Store>,
    ttl: Duration,
}

impl RefreshTokenManager {
    pub fn new(store: Arc<dyn Store>, ttl: Duration) -> Self {
        Self { store, ttl }
    }

    fn token_key(token: &str) -> String {
        format!("rt:tok:{token}")
    }

    fn family_revoked_key(family_id: &str) -> String {
        format!("rt:fam_revoked:{family_id}")
    }

    /// Issue a brand new refresh token in a fresh token family for `subject`.
    pub async fn issue(&self, subject: &str) -> Result<RefreshTokenPair, AuthError> {
        let family_id = generate_opaque_token("fam");
        let token = generate_opaque_token("rt");
        let record = StoredRefreshToken {
            family_id: family_id.clone(),
            subject: subject.to_string(),
            generation: 1,
            used: false,
        };
        let bytes =
            serde_json::to_vec(&record).map_err(|e| AuthError::StoreFailure(e.to_string()))?;
        self.store
            .set(&Self::token_key(&token), bytes, Some(self.ttl))
            .await
            .map_err(|e| AuthError::StoreFailure(e.0))?;

        Ok(RefreshTokenPair {
            token,
            family_id,
            subject: subject.to_string(),
            generation: 1,
        })
    }

    /// Rotate an existing refresh token. If a previously used token is replayed,
    /// the entire token family is immediately revoked and [`AuthError::TokenReused`] is returned.
    pub async fn rotate(&self, token: &str) -> Result<RefreshTokenPair, AuthError> {
        let tkey = Self::token_key(token);
        let Some(bytes) = self
            .store
            .get(&tkey)
            .await
            .map_err(|e| AuthError::StoreFailure(e.0))?
        else {
            return Err(AuthError::InvalidToken("unknown refresh token".into()));
        };

        let mut record: StoredRefreshToken = serde_json::from_slice(&bytes)
            .map_err(|e| AuthError::StoreFailure(e.to_string()))?;

        // Check if family is already revoked
        if self
            .store
            .get(&Self::family_revoked_key(&record.family_id))
            .await
            .map_err(|e| AuthError::StoreFailure(e.0))?
            .is_some()
        {
            return Err(AuthError::TokenReused);
        }

        // Reuse detection: token was already rotated!
        if record.used {
            self.revoke_family(&record.family_id).await?;
            return Err(AuthError::TokenReused);
        }

        // Mark current token as used
        record.used = true;
        let updated =
            serde_json::to_vec(&record).map_err(|e| AuthError::StoreFailure(e.to_string()))?;
        self.store
            .set(&tkey, updated, Some(self.ttl))
            .await
            .map_err(|e| AuthError::StoreFailure(e.0))?;

        // Issue next token in the same family
        let next_gen = record.generation + 1;
        let next_token = generate_opaque_token("rt");
        let next_record = StoredRefreshToken {
            family_id: record.family_id.clone(),
            subject: record.subject.clone(),
            generation: next_gen,
            used: false,
        };
        let next_bytes = serde_json::to_vec(&next_record)
            .map_err(|e| AuthError::StoreFailure(e.to_string()))?;
        self.store
            .set(&Self::token_key(&next_token), next_bytes, Some(self.ttl))
            .await
            .map_err(|e| AuthError::StoreFailure(e.0))?;

        Ok(RefreshTokenPair {
            token: next_token,
            family_id: record.family_id,
            subject: record.subject,
            generation: next_gen,
        })
    }

    /// Revoke all tokens belonging to `family_id`.
    pub async fn revoke_family(&self, family_id: &str) -> Result<(), AuthError> {
        self.store
            .set(
                &Self::family_revoked_key(family_id),
                b"1".to_vec(),
                Some(self.ttl),
            )
            .await
            .map_err(|e| AuthError::StoreFailure(e.0))
    }
}
