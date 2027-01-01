use super::ApiError;
use axum::http::{header, HeaderMap, StatusCode};
use chrono::Utc;
use hmac::{Hmac, Mac};
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha1::Sha1;
use sqlx::SqlitePool;

type HmacSha1 = Hmac<Sha1>;

#[derive(Clone, Debug)]
pub struct User {
    pub id: i64,
    pub name: String,
    pub display_name: String,
    pub email: String,
    pub note: String,
    pub avatar: String,
    pub password_hash: String,
    pub verifier: String,
    pub status: i64,
    pub is_admin: i64,
    pub totp_secret: Option<String>,
    pub totp_pending: Option<String>,
    pub totp_enabled: i64,
    pub oidc_subject: Option<String>,
    pub ldap_dn: Option<String>,
    // Tokens issued (iat) before this timestamp are rejected; kept for
    // backwards compatibility with databases/tokens issued by earlier builds.
    pub token_valid_after: i64,
    // Monotonic per-user counter embedded in new tokens (Claims.tv). A password
    // change increments it atomically so every previously issued token —
    // including one minted in the same second as the change — is revoked.
    pub token_version: i64,
}

// Hand-written FromRow avoids the `sqlx-macros` proc-macro (its DLL fails to
// load on Windows CI with "LoadLibraryExW failed ... os error 1114"). The two
// revocation columns default to 0 for rows written before those migrations.
impl<'r> sqlx::FromRow<'r, sqlx::sqlite::SqliteRow> for User {
    fn from_row(row: &'r sqlx::sqlite::SqliteRow) -> Result<Self, sqlx::Error> {
        use sqlx::Row as _;
        Ok(User {
            id: row.try_get("id")?,
            name: row.try_get("name")?,
            display_name: row.try_get("display_name")?,
            email: row.try_get("email")?,
            note: row.try_get("note")?,
            avatar: row.try_get("avatar")?,
            password_hash: row.try_get("password_hash")?,
            verifier: row.try_get("verifier")?,
            status: row.try_get("status")?,
            is_admin: row.try_get("is_admin")?,
            totp_secret: row.try_get("totp_secret")?,
            totp_pending: row.try_get("totp_pending")?,
            totp_enabled: row.try_get("totp_enabled")?,
            oidc_subject: row.try_get("oidc_subject")?,
            ldap_dn: row.try_get("ldap_dn")?,
            token_valid_after: row.try_get("token_valid_after").unwrap_or(0),
            token_version: row.try_get("token_version").unwrap_or(0),
        })
    }
}

impl User {
    pub fn is_admin(&self) -> bool {
        self.is_admin != 0
    }

    pub fn active(&self) -> bool {
        self.status == 1
    }

    pub fn payload(&self) -> Value {
        json!({
            "name": self.name,
            "display_name": self.display_name,
            "avatar": self.avatar,
            "email": self.email,
            "note": self.note,
            "verifier": self.verifier,
            "status": self.status,
            "is_admin": self.is_admin(),
            "totp_enabled": self.totp_enabled != 0,
            "oidc": self.oidc_subject.is_some(),
            "ldap": self.ldap_dn.is_some(),
        })
    }

    pub fn admin_payload(&self) -> Value {
        let mut value = self.payload();
        if let Some(obj) = value.as_object_mut() {
            obj.insert("id".into(), json!(self.id));
        }
        value
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub sub: i64,
    pub name: String,
    pub kind: String,
    pub exp: usize,
    pub iat: usize,
    pub jti: String,
    // Older tokens omit this field and decode as version 0; their validity is
    // still governed by token_valid_after until they are replaced at next login.
    #[serde(default)]
    pub tv: i64,
}

pub enum TokenKind {
    Access,
    Tfa,
}

impl TokenKind {
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            TokenKind::Access => "access",
            TokenKind::Tfa => "tfa",
        }
    }
}

fn validate() -> Validation {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.validate_exp = true;
    // No clock-skew leeway: tokens are minted by this server's own clock, so
    // expiration, revocation storage and cleanup all share one exact boundary.
    // A positive leeway would otherwise accept tokens past exp after their
    // revocation rows had already been purged.
    validation.leeway = 0;
    validation
}

pub fn issue_token(
    secret: &[u8],
    user_id: i64,
    name: &str,
    kind: TokenKind,
    ttl_secs: i64,
    token_version: i64,
) -> Result<String, ApiError> {
    let now = Utc::now().timestamp();
    let claims = Claims {
        sub: user_id,
        name: name.to_owned(),
        kind: kind.as_str().to_owned(),
        iat: now as usize,
        exp: (now + ttl_secs) as usize,
        jti: uuid::Uuid::new_v4().to_string(),
        tv: token_version,
    };
    encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(secret),
    )
    .map_err(|e| ApiError::internal(format!("token error: {e}")))
}

pub fn decode_token(secret: &[u8], token: &str) -> Result<Claims, ApiError> {
    decode::<Claims>(token, &DecodingKey::from_secret(secret), &validate())
        .map(|data| data.claims)
        .map_err(|_| ApiError::unauthorized("Invalid or expired token"))
}

pub fn bearer(headers: &HeaderMap) -> Result<String, ApiError> {
    let value = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::unauthorized("Missing authorization header"))?;
    let token = value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| ApiError::unauthorized("Invalid authorization header"))?;
    Ok(token.to_owned())
}

pub async fn find_user(pool: &SqlitePool, id: i64) -> Result<Option<User>, ApiError> {
    Ok(sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = ?")
        .bind(id)
        .fetch_optional(pool)
        .await?)
}

pub async fn find_user_by_name(pool: &SqlitePool, name: &str) -> Result<Option<User>, ApiError> {
    Ok(sqlx::query_as::<_, User>("SELECT * FROM users WHERE name = ? COLLATE NOCASE")
        .bind(name)
        .fetch_optional(pool)
        .await?)
}

pub async fn authed_user(
    pool: &SqlitePool,
    secret: &[u8],
    headers: &HeaderMap,
) -> Result<User, ApiError> {
    let token = bearer(headers)?;
    let claims = decode_token(secret, &token)?;
    if claims.kind != TokenKind::Access.as_str() {
        return Err(ApiError::unauthorized("Invalid token kind"));
    }
    // Single-use revocation (logout) and per-user invalidation (password
    // change) for previously issued tokens.
    let revoked: Option<i64> = sqlx::query_scalar("SELECT 1 FROM revoked_tokens WHERE jti = ?")
        .bind(&claims.jti)
        .fetch_optional(pool)
        .await?;
    if revoked.is_some() {
        return Err(ApiError::unauthorized("Token has been revoked"));
    }
    let user = find_user(pool, claims.sub)
        .await?
        .ok_or_else(|| ApiError::unauthorized("User no longer exists"))?;
    if !user.active() {
        return Err(ApiError::forbidden("User is disabled"));
    }
    if (claims.iat as i64) < user.token_valid_after {
        return Err(ApiError::unauthorized("Token has been revoked"));
    }
    // Monotonic token version revokes all earlier tokens atomically, closing
    // the same-second password-change race of second-granularity timestamps.
    // Tokens from older builds decode tv=0 and remain governed by
    // token_valid_after until the user's version is bumped on a password change.
    if claims.tv < user.token_version {
        return Err(ApiError::unauthorized("Token has been revoked"));
    }
    Ok(user)
}

/// Marks the bearer token as unusable (logout). Tolerates invalid or missing
/// tokens so logout always succeeds from the client's point of view.
pub async fn revoke_current_token(pool: &SqlitePool, secret: &[u8], headers: &HeaderMap) {
    let token = match bearer(headers) {
        Ok(t) => t,
        Err(_) => return,
    };
    let Ok(claims) = decode_token(secret, &token) else {
        return;
    };
    if claims.kind != TokenKind::Access.as_str() {
        return;
    }
    let now = Utc::now().timestamp();
    let exp = claims.exp as i64;
    if exp <= now {
        return;
    }
    let _ = sqlx::query("INSERT OR IGNORE INTO revoked_tokens (jti, expires_at) VALUES (?, ?)")
        .bind(&claims.jti)
        .bind(exp)
        .execute(pool)
        .await;
    // Opportunistic cleanup of already-expired revocations.
    let _ = sqlx::query("DELETE FROM revoked_tokens WHERE expires_at < ?")
        .bind(now)
        .execute(pool)
        .await;
}

pub async fn optional_user(
    pool: &SqlitePool,
    secret: &[u8],
    headers: &HeaderMap,
) -> Option<User> {
    authed_user(pool, secret, headers).await.ok()
}

pub async fn require_admin(
    pool: &SqlitePool,
    secret: &[u8],
    headers: &HeaderMap,
) -> Result<User, ApiError> {
    let user = authed_user(pool, secret, headers).await?;
    if !user.is_admin() {
        return Err(ApiError::forbidden("Administrator privileges required"));
    }
    Ok(user)
}

pub async fn hash_password(password: String) -> Result<String, ApiError> {
    if password.len() < 4 {
        return Err(ApiError::bad_request("Password must be at least 4 characters"));
    }
    hbb_common::tokio::task::spawn_blocking(move || bcrypt::hash(password, 10))
        .await
        .map_err(|e| ApiError::internal(format!("password task failed: {e}")))?
        .map_err(|e| ApiError::internal(format!("password hash failed: {e}")))
}

pub async fn verify_password(password: String, hash: String) -> bool {
    hbb_common::tokio::task::spawn_blocking(move || bcrypt::verify(password, &hash).unwrap_or(false))
        .await
        .unwrap_or(false)
}

/// Base32 without padding, as used by authenticator apps.
const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for &b in data {
        buffer = (buffer << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((buffer >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn base32_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for c in input.chars() {
        if c == '=' || c.is_whitespace() {
            continue;
        }
        let idx = B32.iter().position(|&b| b as char == c.to_ascii_uppercase())?;
        buffer = (buffer << 5) | idx as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 255) as u8);
        }
    }
    Some(out)
}

pub fn new_totp_secret() -> String {
    let mut bytes = [0u8; 20];
    bytes[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    bytes[16..].copy_from_slice(&uuid::Uuid::new_v4().as_bytes()[..4]);
    base32_encode(&bytes)
}

pub fn totp_code(secret: &str, step: u64) -> Option<String> {
    let key = base32_decode(secret)?;
    let mut mac = HmacSha1::new_from_slice(&key).ok()?;
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0f) as usize;
    let value = ((digest[offset] as u32 & 0x7f) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | (digest[offset + 3] as u32);
    Some(format!("{:06}", value % 1_000_000))
}

pub fn verify_totp(secret: &str, code: &str) -> bool {
    let code = code.trim();
    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let step = (Utc::now().timestamp() as u64) / 30;
    (step.saturating_sub(1)..=step + 1)
        .filter_map(|s| totp_code(secret, s))
        .any(|expected| constant_time_eq(expected.as_bytes(), code.as_bytes()))
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn otpauth_url(issuer: &str, account: &str, secret: &str) -> String {
    format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits=6&period=30",
        urlencoding(issuer),
        urlencoding(account),
        secret,
        urlencoding(issuer),
    )
}

fn urlencoding(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

pub fn admin_required_error() -> ApiError {
    ApiError::new(StatusCode::FORBIDDEN, "Administrator privileges required")
}
