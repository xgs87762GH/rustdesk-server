use super::auth::{
    authed_user, decode_token, find_user, find_user_by_name, hash_password, issue_token, optional_user,
    verify_password, verify_totp, TokenKind, User,
};
use super::{ok_json, parse_body, parse_optional_body, ApiError, ApiState};
use axum::body::Bytes;
use axum::extract::{Path, Query};
use axum::http::{HeaderMap, StatusCode};
use axum::{Extension, Json};
use chrono::Utc;
use hbb_common::log;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Row, SqlitePool};
use std::time::{Duration, Instant};

// ---------- shared helpers ----------

pub fn now_ts() -> i64 {
    Utc::now().timestamp()
}

pub fn peer_online_sql() -> &'static str {
    "(online != 0 AND last_seen > strftime('%s','now') - 120)"
}

pub fn is_online(online: i64, last_seen: i64) -> bool {
    online != 0 && last_seen > now_ts() - 120
}

pub(super) fn client_ip(headers: &HeaderMap) -> String {
    for name in ["x-real-ip", "x-forwarded-for"] {
        if let Some(v) = headers.get(name).and_then(|v| v.to_str().ok()) {
            let first = v.split(',').next().unwrap_or("").trim();
            if !first.is_empty() {
                return first.chars().take(64).collect();
            }
        }
    }
    String::new()
}

fn data_str(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(|x| match x {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            _ => None,
        })
        .unwrap_or_default()
}

fn data_i64(v: &Value, key: &str) -> i64 {
    v.get(key)
        .and_then(|x| {
            x.as_i64()
                .or_else(|| x.as_str().and_then(|s| s.parse().ok()))
                .or_else(|| x.as_bool().map(|b| if b { 1 } else { 0 }))
        })
        .unwrap_or(0)
}

fn data_bool(v: &Value, key: &str) -> bool {
    match v.get(key) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s.eq_ignore_ascii_case("true") || s == "1",
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
        _ => false,
    }
}

fn tags_from_value(v: Option<&Value>) -> Vec<String> {
    v.and_then(|t| t.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_owned()))
                .filter(|s| !s.is_empty())
                .take(64)
                .collect()
        })
        .unwrap_or_default()
}

// ---------- login ----------

#[derive(Deserialize, Default)]
pub struct LoginReq {
    username: Option<String>,
    password: Option<String>,
    id: Option<String>,
    uuid: Option<String>,
    #[serde(rename = "type")]
    typ: Option<String>,
    #[serde(rename = "verificationCode")]
    verification_code: Option<String>,
    #[serde(rename = "tfaCode")]
    tfa_code: Option<String>,
    secret: Option<String>,
}

pub async fn login_options(Extension(state): Extension<ApiState>) -> Result<Json<Value>, ApiError> {
    let raw = super::schema::get_setting(&state.pool, "oidc_providers").await?;
    let providers: Vec<Value> = raw
        .and_then(|s| serde_json::from_str::<Vec<Value>>(&s).ok())
        .unwrap_or_default();
    let mut options = Vec::new();
    for p in providers {
        if !data_bool(&p, "enabled") {
            continue;
        }
        let name = data_str(&p, "name");
        if !name.is_empty() {
            options.push(format!("oidc/{name}"));
        }
    }
    Ok(Json(json!(options)))
}

async fn access_response(state: &ApiState, user: &User) -> Result<Value, ApiError> {
    let token = issue_token(&state.jwt_secret, user.id, &user.name, TokenKind::Access, 30 * 24 * 3600, user.token_version)?;
    Ok(json!({ "type": "access_token", "access_token": token, "user": user.payload() }))
}

async fn record_login_failure(state: &ApiState, key: &str, ip: &str) {
    let mut fails = state.login_fails.lock().await;
    let count = {
        let entry = fails.entry(key.to_owned()).or_insert((0, Instant::now()));
        if entry.1.elapsed() > Duration::from_secs(600) {
            *entry = (0, Instant::now());
        }
        entry.0 = entry.0.saturating_add(1);
        entry.0
    };
    if fails.len() > 2000 {
        fails.retain(|_, (_, t)| t.elapsed() < Duration::from_secs(600));
    }
    log::warn!(
        "Failed login attempt for {} from {} (count {})",
        key.split('|').next().unwrap_or(""),
        ip,
        count
    );
}

async fn check_login_throttle(state: &ApiState, key: &str) -> Result<(), ApiError> {
    let fails = state.login_fails.lock().await;
    if let Some((count, started)) = fails.get(key) {
        // Must match the window in record_login_failure (600s): blocking only
        // for the first 60s of the window would let unlimited attempts after.
        if *count >= 5 && started.elapsed() < Duration::from_secs(600) {
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many login attempts, please try again later",
            ));
        }
    }
    Ok(())
}

async fn ldap_login(state: &ApiState, username: &str, password: &str) -> Result<Option<User>, ApiError> {
    let ldap_result = hbb_common::tokio::time::timeout(
        Duration::from_secs(5),
        super::ldap::authenticate(&state.pool, username, password),
    )
    .await
    .map_err(|_| ApiError::new(StatusCode::GATEWAY_TIMEOUT, "LDAP server timed out"))??;
    let Some(ldap_user) = ldap_result else {
        return Ok(None);
    };
    let mut existing = sqlx::query_as::<_, User>("SELECT * FROM users WHERE ldap_dn = ?")
        .bind(&ldap_user.dn)
        .fetch_optional(&state.pool)
        .await?;
    if existing.is_none() && !ldap_user.email.trim().is_empty() {
        existing = sqlx::query_as::<_, User>("SELECT * FROM users WHERE email != '' AND email = ? COLLATE NOCASE")
            .bind(ldap_user.email.trim())
            .fetch_optional(&state.pool)
            .await?;
    }
    if existing.is_none() {
        existing = find_user_by_name(&state.pool, ldap_user.username.trim()).await?;
    }
    if let Some(user) = existing {
        if let Some(dn) = user.ldap_dn.as_deref() {
            if dn != ldap_user.dn {
                return Ok(None);
            }
        }
        sqlx::query("UPDATE users SET ldap_dn = ?, email = CASE WHEN email = '' THEN ? ELSE email END, display_name = CASE WHEN display_name = '' THEN ? ELSE display_name END, updated_at = ? WHERE id = ?")
            .bind(&ldap_user.dn)
            .bind(ldap_user.email.trim())
            .bind(&ldap_user.display_name)
            .bind(now_ts())
            .bind(user.id)
            .execute(&state.pool)
            .await?;
        return find_user(&state.pool, user.id).await;
    }
    let base: String = {
        let raw = if ldap_user.username.trim().is_empty() {
            ldap_user.email.split('@').next().unwrap_or("")
        } else {
            ldap_user.username.trim()
        };
        let cleaned: String = raw
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'))
            .take(54)
            .collect();
        if cleaned.is_empty() { "ldap".to_owned() } else { cleaned }
    };
    let mut name = base.clone();
    let mut suffix = 1u32;
    while find_user_by_name(&state.pool, &name).await?.is_some() {
        suffix += 1;
        name = format!("{base}_{suffix}");
    }
    let password_hash = hash_password(uuid::Uuid::new_v4().simple().to_string()).await?;
    let ts = now_ts();
    sqlx::query("INSERT INTO users (name, display_name, email, password_hash, status, is_admin, ldap_dn, created_at, updated_at) VALUES (?, ?, ?, ?, 1, 0, ?, ?, ?)")
        .bind(&name)
        .bind(&ldap_user.display_name)
        .bind(ldap_user.email.trim())
        .bind(&password_hash)
        .bind(&ldap_user.dn)
        .bind(ts)
        .bind(ts)
        .execute(&state.pool)
        .await?;
    let row = sqlx::query("SELECT id FROM users WHERE name = ?")
        .bind(&name)
        .fetch_one(&state.pool)
        .await?;
    let id: i64 = row.try_get("id")?;
    ensure_personal_ab(&state.pool, id).await?;
    find_user(&state.pool, id).await
}

pub async fn login(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let req: LoginReq = parse_body(&body)?;
    let ip = client_ip(&headers);
    let is_tfa = req.secret.as_deref().map(|s| !s.is_empty()).unwrap_or(false);
    if is_tfa {
        let secret = req.secret.unwrap_or_default();
        let claims = decode_token(&state.jwt_secret, &secret)?;
        if claims.kind != TokenKind::Tfa.as_str() {
            return Err(ApiError::unauthorized("Invalid verification session"));
        }
        let user = find_user(&state.pool, claims.sub)
            .await?
            .ok_or_else(|| ApiError::unauthorized("Invalid verification session"))?;
        // A password reset/change must invalidate an in-flight TFA session too,
        // otherwise the old TFA token + TOTP could mint a fresh long-lived
        // access token after the password was reset.
        if (claims.iat as i64) < user.token_valid_after || claims.tv < user.token_version {
            return Err(ApiError::unauthorized("Invalid verification session"));
        }
        if !user.active() {
            return Err(ApiError::forbidden("User is disabled"));
        }
        let key = format!("{}|{}", user.name, ip);
        check_login_throttle(&state, &key).await?;
        let totp_secret = user
            .totp_secret
            .as_deref()
            .filter(|_| user.totp_enabled != 0)
            .ok_or_else(|| ApiError::unauthorized("Two-factor authentication is not enabled"))?;
        let code = req
            .tfa_code
            .as_deref()
            .filter(|s| !s.is_empty())
            .or(req.verification_code.as_deref())
            .unwrap_or("");
        if !verify_totp(totp_secret, code) {
            record_login_failure(&state, &key, &ip).await;
            return Err(ApiError::unauthorized("Invalid verification code"));
        }
        state.login_fails.lock().await.remove(&key);
        let value = access_response(&state, &user).await?;
        associate_device(&state, &user, req.id.as_deref(), req.uuid.as_deref(), &ip).await.ok();
        return Ok(Json(value));
    }
    let username = req.username.unwrap_or_default().trim().trim().to_owned();
    let password = req.password.unwrap_or_default();
    if username.is_empty() || password.is_empty() {
        return Err(ApiError::bad_request("Username and password are required"));
    }
    let key = format!("{}|{}", username, ip);
    check_login_throttle(&state, &key).await?;
    let mut ldap_verified = false;
    let mut user = if let Some(u) = find_user_by_name(&state.pool, &username).await? {
        if verify_password(password.clone(), u.password_hash.clone()).await {
            u
        } else if let Some(u) = ldap_login(&state, &username, &password).await? {
            ldap_verified = true;
            u
        } else {
            record_login_failure(&state, &key, &ip).await;
            return Err(ApiError::unauthorized("Invalid username or password"));
        }
    } else if let Some(u) = ldap_login(&state, &username, &password).await? {
        ldap_verified = true;
        u
    } else {
        record_login_failure(&state, &key, &ip).await;
        return Err(ApiError::unauthorized("Invalid username or password"));
    };
    let _ = ldap_verified;
    if !user.active() {
        return Err(ApiError::forbidden("User is disabled"));
    }
    state.login_fails.lock().await.remove(&key);
    if user.totp_enabled != 0 && user.totp_secret.is_some() {
        let secret = issue_token(&state.jwt_secret, user.id, &user.name, TokenKind::Tfa, 300, user.token_version)?;
        return Ok(Json(json!({
            "type": "email_check",
            "tfa_type": "tfa_check",
            "secret": secret,
            "user": user.payload(),
        })));
    }
    let value = access_response(&state, &user).await?;
    associate_device(&state, &user, req.id.as_deref(), req.uuid.as_deref(), &ip).await.ok();
    Ok(Json(value))
}

pub async fn logout(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
) -> Json<Value> {
    // Revoke the presented access token for the rest of its lifetime.
    super::auth::revoke_current_token(&state.pool, &state.jwt_secret, &headers).await;
    ok_json()
}

async fn associate_device(
    state: &ApiState,
    user: &User,
    id: Option<&str>,
    uuid: Option<&str>,
    ip: &str,
) -> Result<(), ApiError> {
    let id = match id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => id.chars().take(128).collect::<String>(),
        None => return Ok(()),
    };
    let uuid = uuid.unwrap_or("").chars().take(256).collect::<String>();
    let now = now_ts();
    let existing = sqlx::query("SELECT uuid, user_id FROM devices WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await?;
    match existing {
        Some(row) => {
            let existing_uuid: String = row.try_get("uuid")?;
            // A device that already carries a uuid may only be reassigned by a
            // request proving the same uuid; an empty uuid must not match.
            let matches = if existing_uuid.is_empty() {
                true
            } else {
                !uuid.is_empty() && existing_uuid == uuid
            };
            if matches {
                sqlx::query("UPDATE devices SET user_id = ?, uuid = CASE WHEN uuid = '' AND ? != '' THEN ? ELSE uuid END, updated_at = ? WHERE id = ?")
                    .bind(user.id)
                    .bind(&uuid)
                    .bind(&uuid)
                    .bind(now)
                    .bind(&id)
                    .execute(&state.pool)
                    .await?;
            }
        }
        None => {
            sqlx::query("INSERT INTO devices (id, uuid, user_id, ip, created_at, updated_at, sysinfo_ver) VALUES (?, ?, ?, ?, ?, ?, '')")
                .bind(&id)
                .bind(&uuid)
                .bind(user.id)
                .bind(ip)
                .bind(now)
                .bind(now)
                .execute(&state.pool)
                .await?;
        }
    }
    Ok(())
}

#[derive(Deserialize, Default)]
pub struct DeviceRef {
    id: Option<String>,
    uuid: Option<String>,
}

pub async fn current_user(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let user = authed_user(&state.pool, &state.jwt_secret, &headers).await?;
    let req: DeviceRef = parse_optional_body(&body)?;
    if req.id.is_some() {
        associate_device(&state, &user, req.id.as_deref(), req.uuid.as_deref(), &client_ip(&headers)).await.ok();
    }
    Ok(Json(user.payload()))
}

// ---------- heartbeat and sysinfo ----------

#[derive(Deserialize, Default)]
pub struct HeartbeatReq {
    id: Option<String>,
    uuid: Option<String>,
    ver: Option<String>,
    modified_at: Option<i64>,
}

pub async fn heartbeat(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let req: HeartbeatReq = parse_body(&body)?;
    let id: String = req
        .id
        .unwrap_or_default()
        .trim()
        .chars()
        .take(128)
        .collect();
    if id.is_empty() {
        return Err(ApiError::bad_request("Device id is required"));
    }
    let uuid: String = req.uuid.unwrap_or_default().chars().take(256).collect();
    let now = now_ts();
    let ip = client_ip(&headers);
    let auth_user = optional_user(&state.pool, &state.jwt_secret, &headers).await;
    let existing = sqlx::query("SELECT uuid, user_id, hostname, sysinfo_ver, strategy_json, strategy_updated_at FROM devices WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await?;
    if let Some(row) = &existing {
        let existing_uuid: String = row.try_get("uuid")?;
        if !existing_uuid.is_empty() && existing_uuid != uuid {
            // A bound device only accepts heartbeats carrying its uuid; an
            // empty uuid must not pass (unauthenticated endpoint).
            return Err(ApiError::bad_request("ID already exists with a different UUID"));
        }
    }
    let mut strategy_json: Option<String> = existing.as_ref().and_then(|r| r.try_get("strategy_json").ok()).flatten();
    let mut strategy_at: i64 = existing.as_ref().and_then(|r| r.try_get("strategy_updated_at").ok()).unwrap_or(0);
    if strategy_json.as_deref().map(|s| s.trim().is_empty()).unwrap_or(true) {
        strategy_json = super::schema::get_setting(&state.pool, "strategy_json").await?;
        strategy_at = sqlx::query("SELECT modified_at FROM settings WHERE key = 'strategy_json'")
            .fetch_optional(&state.pool)
            .await?
            .and_then(|r| r.try_get::<i64, _>("modified_at").ok())
            .unwrap_or(0);
    }
    let strategy_value = strategy_json
        .as_deref()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .filter(|v| {
            v.get("config_options").and_then(|x| x.as_object()).map(|m| !m.is_empty()).unwrap_or(false)
                || v.get("extra").and_then(|x| x.as_object()).map(|m| !m.is_empty()).unwrap_or(false)
        });
    if let Some(row) = &existing {
        let existing_user: Option<i64> = row.try_get("user_id")?;
        let new_user = if existing_user.is_none() { auth_user.as_ref().map(|u| u.id) } else { existing_user };
        sqlx::query("UPDATE devices SET online = 1, last_seen = ?, ip = ?, version = CASE WHEN ? != '' THEN ? ELSE version END, uuid = CASE WHEN uuid = '' AND ? != '' THEN ? ELSE uuid END, user_id = ?, updated_at = ? WHERE id = ?")
            .bind(now)
            .bind(&ip)
            .bind(req.ver.clone().unwrap_or_default())
            .bind(req.ver.as_deref().unwrap_or(""))
            .bind(&uuid)
            .bind(&uuid)
            .bind(new_user)
            .bind(now)
            .bind(&id)
            .execute(&state.pool)
            .await?;
    } else {
        let owner = auth_user.as_ref().map(|u| u.id);
        sqlx::query("INSERT INTO devices (id, uuid, user_id, version, online, last_seen, ip, created_at, updated_at, sysinfo_ver) VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, '')")
            .bind(&id)
            .bind(&uuid)
            .bind(owner)
            .bind(req.ver.clone().unwrap_or_default())
            .bind(now)
            .bind(&ip)
            .bind(now)
            .bind(now)
            .execute(&state.pool)
            .await?;
    }
    let sysinfo_missing = match &existing {
        Some(row) => row.try_get::<String, _>("sysinfo_ver").map(|s| s.is_empty()).unwrap_or(true),
        None => true,
    };
    let mut response = json!({
        "sysinfo": sysinfo_missing,
        "disconnect": [],
    });
    if let (Some(strategy), Some(_)) = (strategy_value, Some(&strategy_json)) {
        let modified_at = req.modified_at.unwrap_or(0);
        if modified_at != strategy_at {
            response["strategy"] = strategy;
            response["modified_at"] = json!(strategy_at);
        }
    }
    Ok(Json(response))
}

pub async fn sysinfo_ver(
    Extension(state): Extension<ApiState>,
) -> Result<String, ApiError> {
    Ok(super::schema::get_setting(&state.pool, "sysinfo_ver")
        .await?
        .unwrap_or_default())
}

pub async fn sysinfo(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<String, ApiError> {
    let v: Value = serde_json::from_slice(&body).map_err(|_| ApiError::bad_request("Invalid JSON body"))?;
    let id = data_str(&v, "id").trim().chars().take(128).collect::<String>();
    if id.is_empty() {
        return Ok("ID_NOT_FOUND".to_owned());
    }
    let uuid = data_str(&v, "uuid").chars().take(256).collect::<String>();
    let existing = sqlx::query("SELECT uuid, user_id FROM devices WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await?;
    let now = now_ts();
    let ip = client_ip(&headers);
    if let Some(row) = &existing {
        let existing_uuid: String = row.try_get("uuid")?;
        if !existing_uuid.is_empty() && existing_uuid != uuid {
            // A bound device only accepts sysinfo uploads carrying its uuid;
            // an empty uuid must not pass (unauthenticated endpoint).
            return Ok("ID_NOT_FOUND".to_owned());
        }
    }
    let hostname = data_str(&v, "hostname");
    let username = data_str(&v, "username");
    let os = data_str(&v, "os");
    let platform = data_str(&v, "platform");
    let version = data_str(&v, "version");
    let info_json = serde_json::to_string(&v).unwrap_or_else(|_| "{}".to_owned());
    let sysinfo_ver = uuid::Uuid::new_v4().to_string();
    if existing.is_some() {
        sqlx::query("UPDATE devices SET hostname = ?, username = ?, os = ?, platform = ?, version = ?, info_json = ?, sysinfo_ver = ?, ip = ?, last_seen = ?, online = 1, uuid = CASE WHEN uuid = '' AND ? != '' THEN ? ELSE uuid END, updated_at = ? WHERE id = ?")
            .bind(&hostname)
            .bind(&username)
            .bind(&os)
            .bind(&platform)
            .bind(&version)
            .bind(&info_json)
            .bind(&sysinfo_ver)
            .bind(&ip)
            .bind(now)
            .bind(&uuid)
            .bind(&uuid)
            .bind(now)
            .bind(&id)
            .execute(&state.pool)
            .await?;
    } else {
        let owner = optional_user(&state.pool, &state.jwt_secret, &headers).await.map(|u| u.id);
        sqlx::query("INSERT INTO devices (id, uuid, name, hostname, os, platform, username, version, user_id, online, last_seen, created_at, updated_at, ip, info_json, sysinfo_ver) VALUES (?, ?, '', ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)")
            .bind(&id)
            .bind(&uuid)
            .bind(&hostname)
            .bind(&os)
            .bind(&platform)
            .bind(&username)
            .bind(&version)
            .bind(owner)
            .bind(now)
            .bind(now)
            .bind(now)
            .bind(&ip)
            .bind(&info_json)
            .bind(&sysinfo_ver)
            .execute(&state.pool)
            .await?;
    }
    if let Some(alias) = v.get("ab_alias").and_then(|x| x.as_str()).filter(|s| !s.trim().is_empty()) {
        let ab_name = v.get("ab_name").and_then(|x| x.as_str()).unwrap_or("");
        if let Ok(Some(guid)) = personal_guid_for(&state.pool, owner_of(&existing, None)).await {
            let _ = ab_name;
            let _ = (guid, alias);
        }
        // Alias/note presets are applied via the address-book API; kept for future sync.
    }
    super::schema::set_setting(&state.pool, "sysinfo_ver", &sysinfo_ver).await?;
    Ok("SYSINFO_UPDATED".to_owned())
}

fn owner_of(existing: &Option<sqlx::sqlite::SqliteRow>, fallback: Option<i64>) -> i64 {
    existing
        .as_ref()
        .and_then(|r| r.try_get::<Option<i64>, _>("user_id").ok().flatten())
        .or(fallback)
        .unwrap_or(0)
}

async fn personal_guid_for(pool: &SqlitePool, user_id: i64) -> Result<Option<String>, ApiError> {
    if user_id == 0 {
        return Ok(None);
    }
    let row = sqlx::query("SELECT guid FROM address_books WHERE owner_user_id = ? AND personal = 1 LIMIT 1")
        .bind(user_id)
        .fetch_optional(pool)
        .await?;
    match row {
        Some(r) => Ok(Some(r.try_get("guid")?)),
        None => Ok(None),
    }
}

// ---------- address book ----------

#[derive(Deserialize, Default)]
pub struct PageQuery {
    current: Option<i64>,
    #[serde(rename = "pageSize")]
    page_size: Option<i64>,
    ab: Option<String>,
    accessible: Option<String>,
    status: Option<i64>,
    id: Option<String>,
    session_id: Option<String>,
    conn_type: Option<i64>,
    #[serde(rename = "file")]
    record_file: Option<String>,
    #[serde(rename = "type")]
    record_type: Option<String>,
    offset: Option<u64>,
    length: Option<usize>,
}

impl PageQuery {
    fn page(&self) -> (i64, i64, i64) {
        let current = self.current.unwrap_or(1).max(1);
        let size = self.page_size.unwrap_or(100).clamp(1, 500);
        (current, size, (current - 1).saturating_mul(size))
    }
}

pub(super) async fn ensure_personal_ab(pool: &SqlitePool, user_id: i64) -> Result<String, ApiError> {
    if let Some(guid) = personal_guid_for(pool, user_id).await? {
        return Ok(guid);
    }
    let owner: String = sqlx::query("SELECT name FROM users WHERE id = ?")
        .bind(user_id)
        .fetch_optional(pool)
        .await?
        .and_then(|r| r.try_get::<String, _>("name").ok())
        .unwrap_or_default();
    if owner.is_empty() {
        return Err(ApiError::not_found("User not found"));
    }
    let guid = uuid::Uuid::new_v4().to_string();
    let now = now_ts();
    sqlx::query("INSERT INTO address_books (guid, name, owner, owner_user_id, rule, shared, personal, created_at, updated_at) VALUES (?, 'My address book', ?, ?, 3, 0, 1, ?, ?)")
        .bind(&guid)
        .bind(&owner)
        .bind(user_id)
        .bind(now)
        .bind(now)
        .execute(pool)
        .await?;
    Ok(guid)
}

pub(super) async fn ab_rule(pool: &SqlitePool, user_id: i64, guid: &str) -> Result<i64, ApiError> {
    let row = sqlx::query("SELECT owner_user_id, rule FROM address_books WHERE guid = ?")
        .bind(guid)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| ApiError::not_found("Address book not found"))?;
    let owner: i64 = row.try_get("owner_user_id")?;
    if owner == user_id {
        return Ok(3);
    }
    let direct: Option<i64> = sqlx::query(
        "SELECT MAX(rule) AS r FROM ab_shares WHERE ab_guid = ? AND (subject_type = 'user' AND subject_id = ? OR subject_type = 'group' AND subject_id IN (SELECT group_id FROM group_members WHERE user_id = ?))",
    )
    .bind(guid)
    .bind(user_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await?
    .and_then(|r| r.try_get::<Option<i64>, _>("r").ok().flatten());
    Ok(direct.unwrap_or(0))
}

async fn require_ab_read(pool: &SqlitePool, user_id: i64, guid: &str) -> Result<i64, ApiError> {
    let rule = ab_rule(pool, user_id, guid).await?;
    if rule < 1 {
        return Err(ApiError::not_found("Address book not found"));
    }
    Ok(rule)
}

async fn require_ab_write(pool: &SqlitePool, user_id: i64, guid: &str) -> Result<i64, ApiError> {
    let rule = ab_rule(pool, user_id, guid).await?;
    if rule < 2 {
        return Err(ApiError::forbidden("No write access to this address book"));
    }
    Ok(rule)
}

fn parse_tags_json(s: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(s).unwrap_or_default()
}

fn peer_map(row: &sqlx::sqlite::SqliteRow, shared: bool) -> Result<Value, ApiError> {
    let mut m = serde_json::Map::new();
    m.insert("id".into(), json!(row.try_get::<String, _>("id")?));
    m.insert("username".into(), json!(row.try_get::<String, _>("username")?));
    m.insert("hostname".into(), json!(row.try_get::<String, _>("hostname")?));
    m.insert("platform".into(), json!(row.try_get::<String, _>("platform")?));
    m.insert("alias".into(), json!(row.try_get::<String, _>("alias")?));
    let tags: String = row.try_get("tags_json")?;
    m.insert("tags".into(), json!(parse_tags_json(&tags)));
    m.insert("forceAlwaysRelay".into(), json!(if row.try_get::<i64, _>("force_always_relay")? != 0 { "true" } else { "false" }));
    let rdp_port: i64 = row.try_get("rdp_port")?;
    m.insert("rdpPort".into(), json!(if rdp_port > 0 { rdp_port.to_string() } else { String::new() }));
    m.insert("rdpUsername".into(), json!(row.try_get::<String, _>("rdp_username")?));
    m.insert("loginName".into(), json!(row.try_get::<String, _>("login_name")?));
    m.insert("device_group_name".into(), json!(""));
    m.insert("note".into(), json!(row.try_get::<String, _>("note")?));
    m.insert("same_server".into(), json!(true));
    if shared {
        m.insert("password".into(), json!(row.try_get::<String, _>("password")?));
    } else {
        m.insert("hash".into(), json!(row.try_get::<String, _>("hash")?));
    }
    Ok(Value::Object(m))
}

pub(super) async fn insert_or_update_peer(
    pool: &SqlitePool,
    guid: &str,
    v: &Value,
    replace: bool,
) -> Result<(), ApiError> {
    let id = data_str(v, "id").trim().chars().take(128).collect::<String>();
    if id.is_empty() {
        return Err(ApiError::bad_request("Peer id is required"));
    }
    let tags = serde_json::to_string(&tags_from_value(v.get("tags")))?;
    let force = if data_bool(v, "forceAlwaysRelay") { 1 } else { 0 };
    let rdp_port = v.get("rdpPort").and_then(|x| x.as_i64().or_else(|| x.as_str().and_then(|s| s.parse().ok()))).unwrap_or(0);
    if replace {
        sqlx::query("INSERT INTO peers (ab_guid, id, alias, hash, password, username, hostname, platform, tags_json, note, force_always_relay, rdp_port, rdp_username, login_name, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(ab_guid, id) DO UPDATE SET alias = excluded.alias, hash = excluded.hash, password = excluded.password, username = excluded.username, hostname = excluded.hostname, platform = excluded.platform, tags_json = excluded.tags_json, note = excluded.note, force_always_relay = excluded.force_always_relay, rdp_port = excluded.rdp_port, rdp_username = excluded.rdp_username, login_name = excluded.login_name, updated_at = excluded.updated_at")
            .bind(guid).bind(&id)
            .bind(data_str(v, "alias")).bind(data_str(v, "hash")).bind(data_str(v, "password"))
            .bind(data_str(v, "username")).bind(data_str(v, "hostname")).bind(data_str(v, "platform"))
            .bind(&tags).bind(data_str(v, "note")).bind(force).bind(rdp_port)
            .bind(data_str(v, "rdpUsername")).bind(data_str(v, "loginName")).bind(now_ts())
            .execute(pool).await?;
    } else {
        let existing = sqlx::query("SELECT * FROM peers WHERE ab_guid = ? AND id = ?")
            .bind(guid).bind(&id).fetch_optional(pool).await?;
        let merged = match existing {
            Some(row) => {
                let mut old = peer_map(&row, false)?;
                if let (Some(old_obj), Some(new_obj)) = (old.as_object_mut(), v.as_object()) {
                    for (k, val) in new_obj {
                        if !val.is_null() {
                            old_obj.insert(k.clone(), val.clone());
                        }
                    }
                }
                old
            }
            None => v.clone(),
        };
        sqlx::query("INSERT INTO peers (ab_guid, id, alias, hash, password, username, hostname, platform, tags_json, note, force_always_relay, rdp_port, rdp_username, login_name, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(ab_guid, id) DO UPDATE SET alias = excluded.alias, hash = excluded.hash, password = excluded.password, username = excluded.username, hostname = excluded.hostname, platform = excluded.platform, tags_json = excluded.tags_json, note = excluded.note, force_always_relay = excluded.force_always_relay, rdp_port = excluded.rdp_port, rdp_username = excluded.rdp_username, login_name = excluded.login_name, updated_at = excluded.updated_at")
            .bind(guid).bind(&id)
            .bind(data_str(&merged, "alias")).bind(data_str(&merged, "hash")).bind(data_str(&merged, "password"))
            .bind(data_str(&merged, "username")).bind(data_str(&merged, "hostname")).bind(data_str(&merged, "platform"))
            .bind(serde_json::to_string(&tags_from_value(merged.get("tags")))?)
            .bind(data_str(&merged, "note")).bind(if data_bool(&merged, "forceAlwaysRelay") { 1 } else { 0 })
            .bind(data_i64(&merged, "rdpPort")).bind(data_str(&merged, "rdpUsername")).bind(data_str(&merged, "loginName")).bind(now_ts())
            .execute(pool).await?;
    }
    Ok(())
}

pub async fn ab_settings() -> Json<Value> {
    Json(json!({ "max_peer_one_ab": 1000 }))
}

pub async fn ab_personal(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = authed_user(&state.pool, &state.jwt_secret, &headers).await?;
    let guid = ensure_personal_ab(&state.pool, user.id).await?;
    Ok(Json(json!({ "guid": guid })))
}

pub async fn ab_list(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let user = authed_user(&state.pool, &state.jwt_secret, &headers).await?;
    let guid = ensure_personal_ab(&state.pool, user.id).await?;
    if body.is_empty() {
        let rows = sqlx::query("SELECT * FROM peers WHERE ab_guid = ? ORDER BY id")
            .bind(&guid)
            .fetch_all(&state.pool)
            .await?;
        let mut peers = Vec::new();
        for row in &rows {
            let p = peer_map(row, false)?;
            peers.push(json!({
                "id": data_str(&p, "id"),
                "username": data_str(&p, "username"),
                "hostname": data_str(&p, "hostname"),
                "platform": data_str(&p, "platform"),
                "alias": data_str(&p, "alias"),
                "tags": p.get("tags").cloned().unwrap_or_else(|| json!([])),
                "hash": data_str(&p, "hash"),
            }));
        }
        let tag_rows = sqlx::query("SELECT name, color FROM tags WHERE ab_guid = ? ORDER BY name")
            .bind(&guid)
            .fetch_all(&state.pool)
            .await?;
        let mut names = Vec::new();
        let mut colors = serde_json::Map::new();
        for t in tag_rows {
            let name: String = t.try_get("name")?;
            let color: i64 = t.try_get("color")?;
            names.push(name.clone());
            colors.insert(name, json!(color));
        }
        let data = json!({
            "tags": names,
            "peers": peers,
            "tag_colors": serde_json::to_string(&Value::Object(colors))?,
        });
        return Ok(Json(json!({ "data": serde_json::to_string(&data)?, "licensed_devices": 0 })));
    }
    let v: Value = parse_body(&body)?;
    let data_raw = v.get("data").and_then(|x| x.as_str()).unwrap_or("");
    let data: Value = serde_json::from_str(data_raw).map_err(|_| ApiError::bad_request("Invalid address book data"))?;
    let peers = data.get("peers").and_then(|x| x.as_array()).cloned().unwrap_or_default();
    let old_ids: Vec<String> = sqlx::query("SELECT id FROM peers WHERE ab_guid = ?")
        .bind(&guid).fetch_all(&state.pool).await?
        .iter().filter_map(|r| r.try_get("id").ok()).collect();
    let existing: Vec<sqlx::sqlite::SqliteRow> = sqlx::query("SELECT * FROM peers WHERE ab_guid = ?")
        .bind(&guid).fetch_all(&state.pool).await?;
    let mut keep = Vec::new();
    for p in &peers {
        let id = data_str(p, "id").trim().chars().take(128).collect::<String>();
        if id.is_empty() || keep.contains(&id) { continue; }
        let prior = existing.iter().find(|r| r.try_get::<String, _>("id").map(|x| x == id).unwrap_or(false));
        let mut row = p.clone();
        if let (Some(prior), Some(obj)) = (prior, row.as_object_mut()) {
            if data_str(p, "password").is_empty() {
                if let Ok(pw) = prior.try_get::<String, _>("password") { obj.insert("password".into(), json!(pw)); }
            }
            if data_str(p, "alias").is_empty() {
                if let Ok(alias) = prior.try_get::<String, _>("alias") { obj.insert("alias".into(), json!(alias)); }
            }
            if !p.get("note").is_some() {
                if let Ok(note) = prior.try_get::<String, _>("note") { obj.insert("note".into(), json!(note)); }
            }
        }
        insert_or_update_peer(&state.pool, &guid, &row, true).await?;
        keep.push(id);
    }
    for id in old_ids {
        if !keep.contains(&id) {
            sqlx::query("DELETE FROM peers WHERE ab_guid = ? AND id = ?").bind(&guid).bind(&id).execute(&state.pool).await?;
        }
    }
    let _ = data;
    Ok(ok_json())
}

pub async fn ab_shared_profiles(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Result<Json<Value>, ApiError> {
    let user = authed_user(&state.pool, &state.jwt_secret, &headers).await?;
    let (_, size, offset) = q.page();
    let rows = sqlx::query("SELECT DISTINCT a.* FROM address_books a LEFT JOIN ab_shares s ON s.ab_guid = a.guid WHERE a.owner_user_id = ? OR (s.subject_type = 'user' AND s.subject_id = ?) OR (s.subject_type = 'group' AND s.subject_id IN (SELECT group_id FROM group_members WHERE user_id = ?)) ORDER BY a.name")
        .bind(user.id).bind(user.id).bind(user.id).fetch_all(&state.pool).await?;
    let mut all = Vec::new();
    for row in rows {
        let guid: String = row.try_get("guid")?;
        let rule = ab_rule(&state.pool, user.id, &guid).await?;
        if rule < 1 { continue; }
        all.push(json!({
            "guid": guid,
            "name": row.try_get::<String, _>("name")?,
            "owner": row.try_get::<String, _>("owner")?,
            "note": row.try_get::<String, _>("note")?,
            "info": {},
            "rule": rule,
        }));
    }
    let total = all.len() as i64;
    let start = offset.max(0) as usize;
    let data: Vec<Value> = all.into_iter().skip(start).take(size as usize).collect();
    Ok(Json(json!({ "total": total, "data": data })))
}

pub async fn ab_peers(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Result<Json<Value>, ApiError> {
    let user = authed_user(&state.pool, &state.jwt_secret, &headers).await?;
    let guid = q.ab.clone().unwrap_or_default();
    let rule = require_ab_read(&state.pool, user.id, &guid).await?;
    let (_current, size, offset) = q.page();
    let total: i64 = sqlx::query("SELECT COUNT(*) AS c FROM peers WHERE ab_guid = ?")
        .bind(&guid).fetch_one(&state.pool).await?.try_get("c")?;
    let rows = sqlx::query("SELECT * FROM peers WHERE ab_guid = ? ORDER BY id LIMIT ? OFFSET ?")
        .bind(&guid).bind(size).bind(offset).fetch_all(&state.pool).await?;
    let shared = rule < 3;
    let mut data = Vec::new();
    for row in &rows {
        data.push(peer_map(row, shared)?);
    }
    Ok(Json(json!({ "total": total, "data": data })))
}

pub async fn ab_tags(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(guid): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let user = authed_user(&state.pool, &state.jwt_secret, &headers).await?;
    let rule = require_ab_read(&state.pool, user.id, &guid).await?;
    let rows = sqlx::query("SELECT name, color FROM tags WHERE ab_guid = ? ORDER BY name")
        .bind(&guid).fetch_all(&state.pool).await?;
    let mut data = Vec::new();
    for row in rows {
        data.push(json!({ "name": row.try_get::<String, _>("name")?, "color": row.try_get::<i64, _>("color")? }));
    }
    if rule < 1 { data.clear(); }
    Ok(Json(json!(data)))
}

pub async fn ab_peer_add(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(guid): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let user = authed_user(&state.pool, &state.jwt_secret, &headers).await?;
    require_ab_write(&state.pool, user.id, &guid).await?;
    let v: Value = parse_body(&body)?;
    insert_or_update_peer(&state.pool, &guid, &v, true).await?;
    Ok(ok_json())
}

pub async fn ab_peer_update(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(guid): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let user = authed_user(&state.pool, &state.jwt_secret, &headers).await?;
    require_ab_write(&state.pool, user.id, &guid).await?;
    let v: Value = parse_body(&body)?;
    let id = data_str(&v, "id");
    if id.is_empty() {
        return Err(ApiError::bad_request("Peer id is required"));
    }
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM peers WHERE ab_guid = ? AND id = ?")
        .bind(&guid).bind(&id).fetch_optional(&state.pool).await?;
    if exists.is_none() {
        return Err(ApiError::not_found("Peer not found"));
    }
    let tags: Option<String> = v.get("tags").map(|t| {
        serde_json::to_string(&tags_from_value(Some(t))).unwrap_or_else(|_| "[]".to_owned())
    });
    let force = v.get("forceAlwaysRelay").map(|_| if data_bool(&v, "forceAlwaysRelay") { 1i64 } else { 0i64 });
    let rdp_port = v.get("rdpPort").map(|_| data_i64(&v, "rdpPort"));
    let opt = |k: &str| v.get(k).and_then(|x| x.as_str()).map(|s| s.to_owned());
    sqlx::query("UPDATE peers SET alias = COALESCE(?, alias), hash = COALESCE(?, hash), password = COALESCE(?, password), username = COALESCE(?, username), hostname = COALESCE(?, hostname), platform = COALESCE(?, platform), tags_json = COALESCE(?, tags_json), note = COALESCE(?, note), force_always_relay = COALESCE(?, force_always_relay), rdp_port = COALESCE(?, rdp_port), rdp_username = COALESCE(?, rdp_username), login_name = COALESCE(?, login_name), updated_at = ? WHERE ab_guid = ? AND id = ?")
        .bind(opt("alias")).bind(opt("hash")).bind(opt("password")).bind(opt("username"))
        .bind(opt("hostname")).bind(opt("platform")).bind(tags).bind(opt("note"))
        .bind(force).bind(rdp_port).bind(opt("rdpUsername")).bind(opt("loginName"))
        .bind(now_ts()).bind(&guid).bind(&id).execute(&state.pool).await?;
    Ok(ok_json())
}

pub async fn ab_peer_delete(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(guid): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let user = authed_user(&state.pool, &state.jwt_secret, &headers).await?;
    require_ab_write(&state.pool, user.id, &guid).await?;
    let ids: Vec<String> = parse_body(&body)?;
    for id in ids.iter().take(1000) {
        sqlx::query("DELETE FROM peers WHERE ab_guid = ? AND id = ?").bind(&guid).bind(id).execute(&state.pool).await?;
    }
    Ok(ok_json())
}

#[derive(Deserialize, Default)]
pub struct TagReq {
    name: Option<String>,
    color: Option<i64>,
    old: Option<String>,
    new: Option<String>,
}

pub async fn ab_tag_add(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(guid): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let user = authed_user(&state.pool, &state.jwt_secret, &headers).await?;
    require_ab_write(&state.pool, user.id, &guid).await?;
    let req: TagReq = parse_body(&body)?;
    let name = req.name.unwrap_or_default().trim().chars().take(64).collect::<String>();
    if name.is_empty() { return Err(ApiError::bad_request("Tag name is required")); }
    sqlx::query("INSERT INTO tags (ab_guid, name, color) VALUES (?, ?, ?) ON CONFLICT(ab_guid, name) DO UPDATE SET color = excluded.color")
        .bind(&guid).bind(&name).bind(req.color.unwrap_or(0)).execute(&state.pool).await?;
    Ok(ok_json())
}

pub async fn ab_tag_rename(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(guid): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let user = authed_user(&state.pool, &state.jwt_secret, &headers).await?;
    require_ab_write(&state.pool, user.id, &guid).await?;
    let req: TagReq = parse_body(&body)?;
    let old = req.old.unwrap_or_default();
    let new = req.new.unwrap_or_default();
    if old.is_empty() || new.is_empty() { return Err(ApiError::bad_request("Tag names are required")); }
    let mut tx = state.pool.begin().await?;
    sqlx::query("UPDATE tags SET name = ? WHERE ab_guid = ? AND name = ?").bind(&new).bind(&guid).bind(&old).execute(&mut *tx).await?;
    let peers: Vec<(String, String)> = sqlx::query_as("SELECT id, tags_json FROM peers WHERE ab_guid = ?")
        .bind(&guid).fetch_all(&mut *tx).await?;
    for (id, tags) in peers {
        let mut list = parse_tags_json(&tags);
        if let Some(pos) = list.iter().position(|t| t == &old) {
            list[pos] = new.clone();
            let json_tags = serde_json::to_string(&list)?;
            sqlx::query("UPDATE peers SET tags_json = ? WHERE ab_guid = ? AND id = ?").bind(json_tags).bind(&guid).bind(id).execute(&mut *tx).await?;
        }
    }
    tx.commit().await?;
    Ok(ok_json())
}

pub async fn ab_tag_update(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(guid): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let user = authed_user(&state.pool, &state.jwt_secret, &headers).await?;
    require_ab_write(&state.pool, user.id, &guid).await?;
    let req: TagReq = parse_body(&body)?;
    let name = req.name.unwrap_or_default();
    if name.is_empty() { return Err(ApiError::bad_request("Tag name is required")); }
    sqlx::query("UPDATE tags SET color = ? WHERE ab_guid = ? AND name = ?")
        .bind(req.color.unwrap_or(0)).bind(&guid).bind(&name).execute(&state.pool).await?;
    Ok(ok_json())
}

pub async fn ab_tag_delete(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(guid): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let user = authed_user(&state.pool, &state.jwt_secret, &headers).await?;
    require_ab_write(&state.pool, user.id, &guid).await?;
    let names: Vec<String> = parse_body(&body)?;
    let mut tx = state.pool.begin().await?;
    for name in names.iter().take(500) {
        sqlx::query("DELETE FROM tags WHERE ab_guid = ? AND name = ?").bind(&guid).bind(name).execute(&mut *tx).await?;
        let peers: Vec<(String, String)> = sqlx::query_as("SELECT id, tags_json FROM peers WHERE ab_guid = ?")
            .bind(&guid).fetch_all(&mut *tx).await?;
        for (id, tags) in peers {
            let mut list = parse_tags_json(&tags);
            let before = list.len();
            list.retain(|t| t != name);
            if list.len() != before {
                let json_tags = serde_json::to_string(&list)?;
                sqlx::query("UPDATE peers SET tags_json = ? WHERE ab_guid = ? AND id = ?").bind(json_tags).bind(&guid).bind(id).execute(&mut *tx).await?;
            }
        }
    }
    tx.commit().await?;
    Ok(ok_json())
}

// ---------- users, peers, groups ----------

pub async fn users(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Result<Json<Value>, ApiError> {
    let _user = authed_user(&state.pool, &state.jwt_secret, &headers).await?;
    let (current, size, offset) = q.page();
    let rows = sqlx::query_as::<_, User>("SELECT * FROM users WHERE status = 1 ORDER BY name")
        .fetch_all(&state.pool).await?;
    let total = rows.len() as i64;
    let mut data = Vec::new();
    for u in rows.into_iter().skip(offset as usize).take(size as usize) {
        data.push(u.payload());
    }
    let _ = current;
    Ok(Json(json!({ "total": total, "data": data })))
}

pub async fn peers(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Result<Json<Value>, ApiError> {
    let _user = authed_user(&state.pool, &state.jwt_secret, &headers).await?;
    let (current, size, offset) = q.page();
    let rows = sqlx::query("SELECT d.*, g.name AS group_name, u.name AS user_name FROM devices d LEFT JOIN groups g ON g.id = d.group_id LEFT JOIN users u ON u.id = d.user_id WHERE d.disabled = 0 ORDER BY d.id")
        .fetch_all(&state.pool).await?;
    let total = rows.len() as i64;
    let mut data = Vec::new();
    for row in rows.into_iter().skip(offset as usize).take(size as usize) {
        data.push(device_payload(&row)?);
    }
    let _ = current;
    Ok(Json(json!({ "total": total, "data": data })))
}

fn device_payload(row: &sqlx::sqlite::SqliteRow) -> Result<Value, ApiError> {
    let hostname: String = row.try_get("hostname")?;
    let os: String = row.try_get("os")?;
    let platform: String = row.try_get("platform")?;
    let version: String = row.try_get("version")?;
    let username: String = row.try_get("username")?;
    let os_label = if platform.is_empty() {
        os.clone()
    } else if version.is_empty() {
        format!("{platform} / {os}")
    } else {
        format!("{platform} / {version}")
    };
    let online: i64 = row.try_get("online")?;
    let last_seen: i64 = row.try_get("last_seen")?;
    Ok(json!({
        "id": row.try_get::<String, _>("id")?,
        "info": {
            "username": username,
            "os": os_label,
            "device_name": if hostname.is_empty() { row.try_get::<String, _>("id")? } else { hostname },
        },
        "status": if is_online(online, last_seen) { 1 } else { 0 },
        "user": row.try_get::<Option<i64>, _>("user_id").unwrap_or(None).unwrap_or(0),
        "user_name": row.try_get::<Option<String>, _>("user_name").ok().flatten().unwrap_or_default(),
        "device_group_name": row.try_get::<Option<String>, _>("group_name").ok().flatten().unwrap_or_default(),
        "note": row.try_get::<String, _>("note")?,
    }))
}

pub async fn accessible_groups(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Result<Json<Value>, ApiError> {
    let _user = authed_user(&state.pool, &state.jwt_secret, &headers).await?;
    let (_, size, offset) = q.page();
    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM groups").fetch_one(&state.pool).await?;
    let rows = sqlx::query("SELECT name FROM groups ORDER BY name LIMIT ? OFFSET ?")
        .bind(size).bind(offset).fetch_all(&state.pool).await?;
    let mut data = Vec::new();
    for row in rows { data.push(json!({ "name": row.try_get::<String, _>("name")? })); }
    Ok(Json(json!({ "total": total, "data": data })))
}

// ---------- audit ----------

#[derive(Deserialize, Default)]
pub struct AuditNoteReq {
    guid: Option<String>,
    note: Option<String>,
}

pub async fn audit_note(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let _user = authed_user(&state.pool, &state.jwt_secret, &headers).await?;
    let req: AuditNoteReq = parse_body(&body)?;
    let guid = req.guid.unwrap_or_default();
    if guid.is_empty() { return Err(ApiError::bad_request("Audit guid is required")); }
    let note = req.note.unwrap_or_default().chars().take(2000).collect::<String>();
    sqlx::query("UPDATE audit_logs SET note = ? WHERE guid = ?").bind(&note).bind(&guid).execute(&state.pool).await?;
    Ok(ok_json())
}

pub async fn audit_upload(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(typ): Path<String>,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    // The audit endpoint is intentionally unauthenticated (device-side), so
    // keep the write bounded: only known audit types and a capped payload.
    // Types sent by the client: conn/file (sessions), alarm (whitelist
    // violations, see post_alarm_audit), login/ab kept for compatibility.
    const AUDIT_TYPES: [&str; 5] = ["conn", "file", "alarm", "login", "ab"];
    const AUDIT_MAX_JSON: usize = 64 * 1024;
    if !AUDIT_TYPES.contains(&typ.as_str()) {
        return Err(ApiError::bad_request("Invalid audit type"));
    }
    // Reject on the raw body size BEFORE parsing/serializing: this endpoint is
    // unauthenticated, so a large valid JSON body must not be materialized
    // into a Value tree or re-serialized before the cap is enforced.
    if body.len() > AUDIT_MAX_JSON {
        return Err(ApiError::bad_request("Audit payload is too large"));
    }
    let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let nonce = data_str(&v, "nonce").chars().take(128).collect::<String>();
    if !nonce.is_empty() {
        let exists: Option<i64> = sqlx::query_scalar("SELECT 1 FROM audit_logs WHERE nonce = ? LIMIT 1")
            .bind(&nonce).fetch_optional(&state.pool).await?;
        if exists.is_some() { return Ok(StatusCode::OK); }
    }
    let device_id = data_str(&v, "id");
    let uuid = data_str(&v, "uuid");
    let peer_id = data_str(&v, "peer_id");
    let mut user_id: Option<i64> = None;
    let mut db_device_id: Option<String> = None;
    if !device_id.is_empty() {
        let row = sqlx::query("SELECT id, uuid, user_id FROM devices WHERE id = ?")
            .bind(&device_id).fetch_optional(&state.pool).await?;
        if let Some(row) = row {
            let stored_uuid: String = row.try_get("uuid")?;
            if uuid.is_empty() || stored_uuid.is_empty() || stored_uuid == uuid {
                db_device_id = Some(row.try_get("id")?);
                user_id = row.try_get("user_id")?;
            }
        }
    }
    let action = data_str(&v, "action");
    let ip = client_ip(&headers);
    let guid = uuid::Uuid::new_v4().to_string();
    let data_json = serde_json::to_string(&v)?;
    if data_json.len() > AUDIT_MAX_JSON {
        return Err(ApiError::bad_request("Audit payload is too large"));
    }
    let insert = sqlx::query("INSERT INTO audit_logs (guid, typ, action, user_id, device_id, peer_id, ip, data_json, note, nonce, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?)")
        .bind(&guid).bind(typ.chars().take(32).collect::<String>()).bind(action)
        .bind(user_id).bind(db_device_id).bind(peer_id).bind(ip).bind(data_json).bind(&nonce).bind(now_ts())
        .execute(&state.pool).await;
    match insert {
        Ok(_) => Ok(StatusCode::OK),
        Err(err) => {
            if !nonce.is_empty() {
                let exists: Option<i64> = sqlx::query_scalar("SELECT 1 FROM audit_logs WHERE nonce = ? LIMIT 1")
                    .bind(&nonce).fetch_optional(&state.pool).await?;
                if exists.is_some() { return Ok(StatusCode::OK); }
            }
            Err(err.into())
        }
    }
}

pub async fn audit_guid_query(
    Extension(state): Extension<ApiState>,
    Path(typ): Path<String>,
    Query(q): Query<PageQuery>,
) -> Result<Json<Value>, ApiError> {
    let id = q.id.unwrap_or_default();
    let session_id = q.session_id.unwrap_or_default();
    let rows = sqlx::query("SELECT guid, peer_id, data_json FROM audit_logs WHERE typ = ? ORDER BY id DESC LIMIT 500")
        .bind(&typ).fetch_all(&state.pool).await?;
    for row in rows {
        let peer: String = row.try_get("peer_id")?;
        if peer != id { continue; }
        let data = row.try_get::<String, _>("data_json").unwrap_or_default();
        let json_v: Value = serde_json::from_str(&data).unwrap_or(Value::Null);
        let sid = data_str(&json_v, "session_id");
        let conn_id = data_str(&json_v, "conn_id");
        if sid == session_id || conn_id == session_id {
            let guid: String = row.try_get("guid")?;
            return Ok(Json(json!(guid)));
        }
    }
    Ok(Json(Value::Null))
}

// Serializes the check-then-append in record_upload so concurrent parts cannot
// each pass the size check against the same stale metadata and together exceed
// the per-recording cap.
static RECORD_APPEND_LOCK: once_cell::sync::Lazy<hbb_common::tokio::sync::Mutex<()>> =
    once_cell::sync::Lazy::new(|| hbb_common::tokio::sync::Mutex::new(()));

// ---------- session recordings ----------

pub async fn record_upload(
    Extension(state): Extension<ApiState>,
    Query(q): Query<PageQuery>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let _ = &state;
    let name = q.record_file.unwrap_or_default();
    if name.is_empty() || name.len() > 200 || name.contains('/') || name.contains('\\') || name.contains("..") || name.contains('\0') {
        return Err(ApiError::bad_request("Invalid recording file name"));
    }
    let base = std::env::var("RUSTDESK_RECORD_DIR").unwrap_or_else(|_| "records".to_owned());
    let dir = std::path::PathBuf::from(base);
    let path = dir.join(&name);
    let typ = q.record_type.unwrap_or_default();
    match typ.as_str() {
        "new" => {
            std::fs::create_dir_all(&dir).map_err(|e| ApiError::internal(format!("record dir: {e}")))?;
            std::fs::write(&path, b"").map_err(|e| ApiError::internal(format!("record file: {e}")))?;
        }
        "part" => {
            if body.len() > 2 * 1024 * 1024 {
                return Err(ApiError::bad_request("Record chunk is too large"));
            }
            std::fs::create_dir_all(&dir).map_err(|e| ApiError::internal(format!("record dir: {e}")))?;
            // Bound the total file size: the endpoint is unauthenticated, so
            // cap a single recording instead of allowing unbounded appends.
            // Configurable for deployments with long recording sessions.
            let max_mb = std::env::var("RUSTDESK_RECORD_MAX_SIZE_MB")
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .filter(|v| *v > 0)
                .unwrap_or(512)
                .min(1_000_000);
            let max_size = max_mb.saturating_mul(1024 * 1024);
            // Check against the opened handle's metadata under a lock so the
            // size check and append are atomic with respect to other parts.
            let _guard = RECORD_APPEND_LOCK.lock().await;
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&path)
                .map_err(|e| ApiError::internal(format!("record file: {e}")))?;
            let current = f.metadata().map(|m| m.len()).unwrap_or(0);
            if current.saturating_add(body.len() as u64) > max_size {
                return Err(ApiError::bad_request("Recording is too large"));
            }
            f.write_all(&body).map_err(|e| ApiError::internal(format!("record write: {e}")))?;
        }
        "remove" => {
            if path.exists() {
                std::fs::remove_file(&path).map_err(|e| ApiError::internal(format!("record remove: {e}")))?;
            }
        }
        "tail" => {}
        _ => return Err(ApiError::bad_request("Invalid recording operation")),
    }
    Ok(Json(json!({})))
}

// ---------- deploy ----------

async fn deploy_token(state: &ApiState, headers: &HeaderMap) -> Result<(), ApiError> {
    let token = super::auth::bearer(headers)?;
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(token.as_bytes());
    let token_hash = digest.iter().map(|b| format!("{:02x}", b)).collect::<String>();
    let now = now_ts();
    let row = sqlx::query("SELECT id FROM deploy_tokens WHERE token_hash = ? AND revoked = 0 AND (expires_at = 0 OR expires_at > ?)")
        .bind(&token_hash).bind(now).fetch_optional(&state.pool).await?;
    if row.is_none() { return Err(ApiError::unauthorized("Invalid deploy token")); }
    Ok(())
}

pub async fn device_deploy(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    deploy_token(&state, &headers).await?;
    let v: Value = parse_body(&body)?;
    let id = data_str(&v, "id").trim().chars().take(128).collect::<String>();
    let uuid = data_str(&v, "uuid").chars().take(256).collect::<String>();
    let pk = data_str(&v, "pk").chars().take(2048).collect::<String>();
    if id.is_empty() || uuid.is_empty() || pk.is_empty() {
        return Ok(Json(json!({ "result": "INVALID_INPUT" })));
    }
    let existing = sqlx::query("SELECT uuid, pk, disabled FROM devices WHERE id = ?")
        .bind(&id).fetch_optional(&state.pool).await?;
    if let Some(row) = existing {
        let stored_uuid: String = row.try_get("uuid")?;
        let stored_pk: String = row.try_get("pk").unwrap_or_default();
        let disabled: i64 = row.try_get("disabled").unwrap_or(0);
        if disabled != 0 { return Ok(Json(json!({ "result": "NOT_ENABLED" }))); }
        if stored_uuid != uuid {
            return Ok(Json(json!({ "result": "ID_TAKEN" })));
        }
        if !stored_pk.is_empty() && stored_pk != pk {
            return Ok(Json(json!({ "result": "ID_TAKEN" })));
        }
        sqlx::query("UPDATE devices SET pk = ?, updated_at = ? WHERE id = ?").bind(&pk).bind(now_ts()).bind(&id).execute(&state.pool).await?;
    } else {
        let now = now_ts();
        sqlx::query("INSERT INTO devices (id, uuid, pk, created_at, updated_at) VALUES (?, ?, ?, ?, ?)")
            .bind(&id).bind(&uuid).bind(&pk).bind(now).bind(now).execute(&state.pool).await?;
    }
    Ok(Json(json!({ "result": "OK" })))
}

pub async fn device_cli(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    deploy_token(&state, &headers).await?;
    let v: Value = parse_body(&body)?;
    let id = data_str(&v, "id").trim().chars().take(128).collect::<String>();
    if id.is_empty() { return Err(ApiError::bad_request("Device id is required")); }
    let uuid = data_str(&v, "uuid").chars().take(256).collect::<String>();
    let pk = data_str(&v, "key").chars().take(2048).collect::<String>();
    let existing = sqlx::query("SELECT uuid FROM devices WHERE id = ?").bind(&id).fetch_optional(&state.pool).await?;
    if let Some(row) = existing {
        let stored: String = row.try_get("uuid")?;
        if !stored.is_empty() && !uuid.is_empty() && stored != uuid {
            return Ok(Json(json!("ID_TAKEN")));
        }
    }
    let now = now_ts();
    sqlx::query("INSERT INTO devices (id, uuid, pk, hostname, username, platform, note, name, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET pk = CASE WHEN excluded.pk != '' THEN excluded.pk ELSE pk END, hostname = CASE WHEN excluded.hostname != '' THEN excluded.hostname ELSE hostname END, username = CASE WHEN excluded.username != '' THEN excluded.username ELSE username END, note = CASE WHEN excluded.note != '' THEN excluded.note ELSE note END, updated_at = excluded.updated_at")
        .bind(&id).bind(&uuid).bind(&pk)
        .bind(data_str(&v, "device_name")).bind(data_str(&v, "device_username"))
        .bind(data_str(&v, "platform")).bind(data_str(&v, "note")).bind(data_str(&v, "device_name"))
        .bind(now).bind(now).execute(&state.pool).await?;
    Ok(Json(json!("Done")))
}

fn verify_switch_grant(pk_b64: &str, id: &str, verifier: &str, timestamp: &str, sig_b64: &str) -> bool {
    use hbb_common::sodiumoxide::crypto::sign;
    let Ok(pk) = base64::decode(pk_b64.trim()) else { return false; };
    let Some(pk) = sign::PublicKey::from_slice(&pk) else { return false; };
    let Ok(sig) = base64::decode(sig_b64.trim()) else { return false; };
    if sig.len() != sign::SIGNATUREBYTES { return false; }
    let mut signed = Vec::with_capacity(sig.len() + 13 + id.len() + verifier.len() + timestamp.len() + 2);
    signed.extend_from_slice(&sig);
    signed.extend_from_slice(b"switch-grant\0");
    signed.extend_from_slice(id.as_bytes());
    signed.push(0);
    signed.extend_from_slice(verifier.as_bytes());
    signed.push(0);
    signed.extend_from_slice(timestamp.as_bytes());
    // sodiumoxide 0.2's detached signature type cannot be built from raw bytes,
    // so verify the concatenated signature+message form instead.
    sign::verify(&signed, &pk).is_ok()
}

/// Registers a signed switch-sides grant for a deployed device. The client
/// derives the code verifier from the one-time switch code and signs
/// `switch-grant\0{id}\0{verifier}\0{timestamp}` with its device key.
pub async fn switch_grant(
    Extension(state): Extension<ApiState>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let v: Value = parse_body(&body)?;
    let id = data_str(&v, "id").trim().chars().take(128).collect::<String>();
    let verifier = data_str(&v, "switch_code_verifier").trim().chars().take(256).collect::<String>();
    let timestamp = data_str(&v, "timestamp").trim().chars().take(32).collect::<String>();
    let signature = data_str(&v, "signature").trim().chars().take(512).collect::<String>();
    let now = now_ts();
    let Ok(ts) = timestamp.parse::<i64>() else {
        return Ok(Json(json!({ "accepted": false, "server_time": now })));
    };
    if id.is_empty() || verifier.is_empty() || (now - ts).abs() > 300 {
        return Ok(Json(json!({ "accepted": false, "server_time": now })));
    }
    let pk = sqlx::query_scalar::<_, String>("SELECT pk FROM devices WHERE id = ? AND disabled = 0")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await?;
    let Some(pk) = pk.filter(|p| !p.is_empty()) else {
        return Ok(Json(json!({ "accepted": false, "server_time": now })));
    };
    if !verify_switch_grant(&pk, &id, &verifier, &timestamp, &signature) {
        return Ok(Json(json!({ "accepted": false, "server_time": now })));
    }
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(verifier.as_bytes());
    let mut hash = String::with_capacity(digest.len() * 2);
    for b in digest {
        hash.push_str(&format!("{b:02x}"));
    }
    let expires = now + 600;
    sqlx::query("DELETE FROM switch_grants WHERE expires_at < ?").bind(now).execute(&state.pool).await?;
    sqlx::query("INSERT OR REPLACE INTO switch_grants (id, verifier_hash, created_at, expires_at) VALUES (?, ?, ?, ?)")
        .bind(&id).bind(&hash).bind(now).bind(expires).execute(&state.pool).await?;
    Ok(Json(json!({ "accepted": true })))
}

#[cfg(test)]
mod tests {
    use super::verify_switch_grant;
    use hbb_common::sodiumoxide::crypto::sign;

    #[test]
    fn switch_grant_signature_is_bound_to_verifier_and_timestamp() {
        let (pk, sk) = sign::gen_keypair();
        let pk_b64 = base64::encode(pk);
        let msg = b"switch-grant\0id1\0verifier1\01700000000";
        let sig = sign::sign_detached(msg, &sk);
        let sig_b64 = base64::encode(sig.to_bytes());
        assert!(verify_switch_grant(&pk_b64, "id1", "verifier1", "1700000000", &sig_b64));
        assert!(!verify_switch_grant(&pk_b64, "id1", "verifier2", "1700000000", &sig_b64));
        assert!(!verify_switch_grant(&pk_b64, "id1", "verifier1", "1700000001", &sig_b64));
        assert!(!verify_switch_grant("not-base64", "id1", "verifier1", "1700000000", &sig_b64));
    }
}
