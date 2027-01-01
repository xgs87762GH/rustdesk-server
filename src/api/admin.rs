use super::auth::{self, TokenKind, User};
use super::client;
use super::{ok_json, parse_body, parse_optional_body, ApiError, ApiState};
use axum::{
    body::Bytes,
    extract::{Extension, Path, Query},
    http::HeaderMap,
    Json,
};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};
use std::collections::HashMap;

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn jstr(v: &Value, key: &str) -> String {
    v.get(key).and_then(|x| x.as_str()).unwrap_or("").to_string()
}

fn opt_str(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(|x| x.as_str()).map(|s| s.to_string())
}

fn jbool(v: &Value, key: &str) -> Option<bool> {
    v.get(key).and_then(|x| x.as_bool())
}

fn jid(v: &Value, key: &str) -> Option<i64> {
    v.get(key).and_then(|x| x.as_i64().or_else(|| x.as_str().and_then(|s| s.parse().ok())))
}

fn id_array(v: Option<&Value>) -> Option<Vec<i64>> {
    v.and_then(|x| x.as_array()).map(|arr| {
        arr.iter()
            .filter_map(|i| i.as_i64().or_else(|| i.as_str().and_then(|s| s.parse().ok())))
            .collect()
    })
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex(&hasher.finalize())
}

#[derive(Deserialize, Default)]
pub struct PageParams {
    current: Option<i64>,
    #[serde(rename = "pageSize")]
    page_size: Option<i64>,
    search: Option<String>,
    typ: Option<String>,
    online: Option<String>,
    group_id: Option<i64>,
    user_id: Option<i64>,
}

impl PageParams {
    fn slice(&self) -> (i64, i64, usize, usize) {
        let current = self.current.unwrap_or(1).max(1);
        let size = self.page_size.unwrap_or(50).clamp(1, 500);
        let offset = (current - 1).saturating_mul(size) as usize;
        (current, size, offset, size as usize)
    }
}

// ---------- admin session ----------

async fn login_throttled(state: &ApiState, key: &str) -> Result<(), ApiError> {
    let fails = state.login_fails.lock().await;
    if let Some((count, started)) = fails.get(key) {
        // Coherent with record_login_failure, which resets the counter every
        // 60s: this is a 5-attempts-per-minute rate limit.
        if *count >= 5 && started.elapsed() < std::time::Duration::from_secs(60) {
            return Err(ApiError::new(
                axum::http::StatusCode::TOO_MANY_REQUESTS,
                "Too many login attempts, please try again later",
            ));
        }
    }
    Ok(())
}

async fn record_login_failure(state: &ApiState, key: &str) {
    let mut fails = state.login_fails.lock().await;
    let now = std::time::Instant::now();
    // Shared login_fails map with the client endpoints (600s window); never
    // evict entries younger than 600s or admin failures would prematurely clear
    // a client's throttling record.
    fails.retain(|_, (_, started)| now.duration_since(*started) < std::time::Duration::from_secs(600));
    let entry = fails.entry(key.to_owned()).or_insert((0, now));
    if now.duration_since(entry.1) >= std::time::Duration::from_secs(60) {
        *entry = (0, now);
    }
    entry.0 = entry.0.saturating_add(1);
}

pub async fn login(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let v: Value = parse_body(&body)?;
    let name = jstr(&v, "username");
    let name = if name.is_empty() { jstr(&v, "name") } else { name };
    let password = jstr(&v, "password");
    if name.trim().is_empty() || password.is_empty() {
        return Err(ApiError::bad_request("Username and password are required"));
    }
    let key = format!("admin|{}|{}", name.trim().to_lowercase(), client::client_ip(&headers));
    login_throttled(&state, &key).await?;
    let Some(user) = auth::find_user_by_name(&state.pool, name.trim()).await? else {
        record_login_failure(&state, &key).await;
        return Err(ApiError::unauthorized("Invalid username or password"));
    };
    if !auth::verify_password(password, user.password_hash.clone()).await {
        record_login_failure(&state, &key).await;
        return Err(ApiError::unauthorized("Invalid username or password"));
    }
    if !user.active() {
        return Err(ApiError::forbidden("User is disabled"));
    }
    if !user.is_admin() {
        return Err(ApiError::forbidden("Administrator privileges required"));
    }
    if user.totp_enabled != 0 {
        if let Some(secret) = user.totp_secret.as_deref() {
            let code = {
                let a = jstr(&v, "code");
                if a.is_empty() { jstr(&v, "tfaCode") } else { a }
            };
            if code.trim().is_empty() {
                return Ok(Json(json!({ "type": "totp_required", "tfa_required": true })));
            }
            if !auth::verify_totp(secret, code.trim()) {
                record_login_failure(&state, &key).await;
                return Err(ApiError::unauthorized("Invalid verification code"));
            }
        }
    }
    state.login_fails.lock().await.remove(&key);
    let token = auth::issue_token(&state.jwt_secret, user.id, &user.name, TokenKind::Access, 7 * 86400, user.token_version)?;
    Ok(Json(json!({
        "access_token": token,
        "token": token,
        "user": user.admin_payload(),
    })))
}

pub async fn me(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    Ok(Json(user.admin_payload()))
}

pub async fn change_own_password(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let user = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let v: Value = parse_body(&body)?;
    let old = {
        let a = jstr(&v, "oldPassword");
        if a.is_empty() { jstr(&v, "old_password") } else { a }
    };
    let new = {
        let a = jstr(&v, "newPassword");
        if a.is_empty() { jstr(&v, "new_password") } else { a }
    };
    if !auth::verify_password(old, user.password_hash.clone()).await {
        return Err(ApiError::unauthorized("Current password is incorrect"));
    }
    let hash = auth::hash_password(new).await?;
    // Invalidate tokens issued before this change, including any minted in the
    // same second: the monotonic version bumps atomically in the same statement.
    sqlx::query(
        "UPDATE users SET password_hash = ?, token_valid_after = ?, token_version = token_version + 1, updated_at = ? WHERE id = ?",
    )
    .bind(hash)
    .bind(now())
    .bind(now())
    .bind(user.id)
    .execute(&state.pool)
    .await?;
    Ok(ok_json())
}

pub async fn setup_2fa(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    if user.totp_enabled != 0 {
        return Err(ApiError::bad_request("Two-factor authentication is already enabled"));
    }
    let secret = auth::new_totp_secret();
    let url = auth::otpauth_url("RustDesk", &user.name, &secret);
    sqlx::query("UPDATE users SET totp_pending = ?, updated_at = ? WHERE id = ?")
        .bind(&secret)
        .bind(now())
        .bind(user.id)
        .execute(&state.pool)
        .await?;
    Ok(Json(json!({ "secret": secret, "otpauth_url": url })))
}

pub async fn enable_2fa(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let user = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let v: Value = parse_body(&body)?;
    let code = jstr(&v, "code");
    let pending = user
        .totp_pending
        .as_deref()
        .ok_or_else(|| ApiError::bad_request("Start two-factor setup first"))?;
    if !auth::verify_totp(pending, &code) {
        return Err(ApiError::bad_request("Invalid verification code"));
    }
    sqlx::query("UPDATE users SET totp_secret = totp_pending, totp_pending = NULL, totp_enabled = 1, updated_at = ? WHERE id = ?")
        .bind(now())
        .bind(user.id)
        .execute(&state.pool)
        .await?;
    Ok(ok_json())
}

pub async fn disable_2fa(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let user = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let v: Value = parse_body(&body)?;
    let code = jstr(&v, "code");
    let password = jstr(&v, "password");
    let valid = match user.totp_secret.as_deref().filter(|_| user.totp_enabled != 0) {
        Some(secret) if !code.is_empty() => auth::verify_totp(secret, &code),
        _ => false,
    };
    let valid = valid || auth::verify_password(password, user.password_hash.clone()).await;
    if !valid {
        return Err(ApiError::unauthorized("Invalid verification code or password"));
    }
    sqlx::query("UPDATE users SET totp_secret = NULL, totp_pending = NULL, totp_enabled = 0, updated_at = ? WHERE id = ?")
        .bind(now())
        .bind(user.id)
        .execute(&state.pool)
        .await?;
    sqlx::query("DELETE FROM totp_recovery WHERE user_id = ?")
        .bind(user.id)
        .execute(&state.pool)
        .await?;
    Ok(ok_json())
}

pub async fn setup_user_2fa(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let user = auth::find_user(&state.pool, id)
        .await?
        .ok_or_else(|| ApiError::not_found("User not found"))?;
    if user.totp_enabled != 0 {
        return Err(ApiError::bad_request("Two-factor authentication is already enabled"));
    }
    let secret = auth::new_totp_secret();
    let url = auth::otpauth_url("RustDesk", &user.name, &secret);
    sqlx::query("UPDATE users SET totp_pending = ?, updated_at = ? WHERE id = ?")
        .bind(&secret)
        .bind(now())
        .bind(user.id)
        .execute(&state.pool)
        .await?;
    Ok(Json(json!({ "secret": secret, "otpauth_url": url })))
}

pub async fn enable_user_2fa(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let v: Value = parse_body(&body)?;
    let user = auth::find_user(&state.pool, id)
        .await?
        .ok_or_else(|| ApiError::not_found("User not found"))?;
    let pending = user
        .totp_pending
        .as_deref()
        .ok_or_else(|| ApiError::bad_request("Start two-factor setup first"))?;
    if !auth::verify_totp(pending, jstr(&v, "code").trim()) {
        return Err(ApiError::bad_request("Invalid verification code"));
    }
    sqlx::query("UPDATE users SET totp_secret = totp_pending, totp_pending = NULL, totp_enabled = 1, updated_at = ? WHERE id = ?")
        .bind(now())
        .bind(user.id)
        .execute(&state.pool)
        .await?;
    Ok(ok_json())
}

// ---------- overview ----------

async fn scalar(pool: &SqlitePool, sql: &str) -> Result<i64, ApiError> {
    Ok(sqlx::query_scalar::<_, i64>(sql).fetch_one(pool).await?)
}

async fn online_count(pool: &SqlitePool) -> Result<i64, ApiError> {
    let rows = sqlx::query("SELECT online, last_seen FROM devices")
        .fetch_all(pool)
        .await?;
    Ok(rows
        .iter()
        .filter(|r| {
            let online: i64 = r.try_get("online").unwrap_or(0);
            let last_seen: i64 = r.try_get("last_seen").unwrap_or(0);
            client::is_online(online, last_seen)
        })
        .count() as i64)
}

pub async fn overview(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let users = scalar(&state.pool, "SELECT COUNT(*) FROM users").await?;
    let devices = scalar(&state.pool, "SELECT COUNT(*) FROM devices").await?;
    let online = online_count(&state.pool).await?;
    let address_books = scalar(&state.pool, "SELECT COUNT(*) FROM address_books").await?;
    let groups = scalar(&state.pool, "SELECT COUNT(*) FROM groups").await?;
    let audit_logs = scalar(&state.pool, "SELECT COUNT(*) FROM audit_logs").await?;
    let relays = scalar(&state.pool, "SELECT COUNT(*) FROM relays WHERE enabled = 1").await?;
    let recent_rows = sqlx::query("SELECT a.*, u.name AS user_name FROM audit_logs a LEFT JOIN users u ON u.id = a.user_id ORDER BY a.id DESC LIMIT 8")
        .fetch_all(&state.pool)
        .await?;
    let recent: Vec<Value> = recent_rows.iter().map(audit_row).collect();
    Ok(Json(json!({
        "users": users,
        "devices": devices,
        "online": online,
        "address_books": address_books,
        "groups": groups,
        "audit_logs": audit_logs,
        "relays": relays,
        "version": env!("CARGO_PKG_VERSION"),
        "recent_audit": recent,
    })))
}

// ---------- users ----------

fn validate_username(name: &str) -> Result<(), ApiError> {
    let name = name.trim();
    if name.is_empty() || name.len() > 64 {
        return Err(ApiError::bad_request("Username must be 1-64 characters"));
    }
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@')) {
        return Err(ApiError::bad_request("Username contains unsupported characters"));
    }
    Ok(())
}

async fn user_group_ids(pool: &SqlitePool, user_id: i64) -> Result<Vec<i64>, ApiError> {
    let rows = sqlx::query("SELECT group_id FROM group_members WHERE user_id = ? ORDER BY group_id")
        .bind(user_id)
        .fetch_all(pool)
        .await?;
    Ok(rows.iter().filter_map(|r| r.try_get("group_id").ok()).collect())
}

async fn user_payload(pool: &SqlitePool, user: &User) -> Result<Value, ApiError> {
    let mut v = user.admin_payload();
    let groups = user_group_ids(pool, user.id).await?;
    if let Some(obj) = v.as_object_mut() {
        obj.insert("groups".into(), json!(groups));
    }
    Ok(v)
}

async fn set_user_groups(pool: &SqlitePool, user_id: i64, ids: &[i64]) -> Result<(), ApiError> {
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM group_members WHERE user_id = ?")
        .bind(user_id)
        .execute(&mut tx)
        .await?;
    for gid in ids {
        let exists = sqlx::query("SELECT 1 FROM groups WHERE id = ?")
            .bind(gid)
            .fetch_optional(&mut tx)
            .await?;
        if exists.is_some() {
            sqlx::query("INSERT OR IGNORE INTO group_members (group_id, user_id) VALUES (?, ?)")
                .bind(gid)
                .bind(user_id)
                .execute(&mut tx)
                .await?;
        }
    }
    tx.commit().await?;
    Ok(())
}

pub async fn list_users(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Query(q): Query<PageParams>,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let rows = sqlx::query_as::<_, User>("SELECT * FROM users ORDER BY id")
        .fetch_all(&state.pool)
        .await?;
    let (_, _, offset, size) = q.slice();
    let search = q.search.unwrap_or_default().to_lowercase();
    let mut data = Vec::new();
    for u in rows {
        if !search.is_empty()
            && !u.name.to_lowercase().contains(&search)
            && !u.display_name.to_lowercase().contains(&search)
            && !u.email.to_lowercase().contains(&search)
        {
            continue;
        }
        data.push(user_payload(&state.pool, &u).await?);
    }
    let total = data.len();
    let data: Vec<Value> = data.into_iter().skip(offset).take(size).collect();
    Ok(Json(json!({ "total": total, "data": data })))
}

pub async fn get_user(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let user = auth::find_user(&state.pool, id)
        .await?
        .ok_or_else(|| ApiError::not_found("User not found"))?;
    Ok(Json(user_payload(&state.pool, &user).await?))
}

pub async fn create_user(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let v: Value = parse_body(&body)?;
    let name = jstr(&v, "name").trim().to_string();
    validate_username(&name)?;
    if auth::find_user_by_name(&state.pool, &name).await?.is_some() {
        return Err(ApiError::conflict("Username already exists"));
    }
    let password = jstr(&v, "password");
    let hash = auth::hash_password(password).await?;
    let display_name = {
        let s = jstr(&v, "display_name");
        if s.is_empty() { name.clone() } else { s }
    };
    let email = jstr(&v, "email");
    let note = jstr(&v, "note");
    let is_admin = jbool(&v, "is_admin").unwrap_or(false) || jbool(&v, "isAdmin").unwrap_or(false);
    let status = jid(&v, "status").unwrap_or(1);
    let ts = now();
    let res = sqlx::query("INSERT INTO users (name, display_name, email, note, password_hash, verifier, status, is_admin, created_at, updated_at) VALUES (?, ?, ?, ?, ?, '', ?, ?, ?, ?)")
        .bind(&name)
        .bind(&display_name)
        .bind(&email)
        .bind(&note)
        .bind(&hash)
        .bind(status)
        .bind(is_admin as i64)
        .bind(ts)
        .bind(ts)
        .execute(&state.pool)
        .await;
    let id = match res {
        Ok(done) => done.last_insert_rowid(),
        Err(err) => {
            if err.to_string().contains("UNIQUE") {
                return Err(ApiError::conflict("Username already exists"));
            }
            return Err(err.into());
        }
    };
    client::ensure_personal_ab(&state.pool, id).await?;
    if let Some(ids) = id_array(v.get("groups").or_else(|| v.get("group_ids"))) {
        set_user_groups(&state.pool, id, &ids).await?;
    }
    let user = auth::find_user(&state.pool, id)
        .await?
        .ok_or_else(|| ApiError::internal("User was not created"))?;
    Ok(Json(user_payload(&state.pool, &user).await?))
}

async fn other_active_admins(pool: &SqlitePool, exclude: i64) -> Result<i64, ApiError> {
    Ok(sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM users WHERE is_admin = 1 AND status = 1 AND id != ?")
        .bind(exclude)
        .fetch_one(pool)
        .await?)
}

pub async fn update_user(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let v: Value = parse_body(&body)?;
    let user = auth::find_user(&state.pool, id)
        .await?
        .ok_or_else(|| ApiError::not_found("User not found"))?;
    let display_name = opt_str(&v, "display_name").unwrap_or(user.display_name.clone());
    let email = opt_str(&v, "email").unwrap_or(user.email.clone());
    let note = opt_str(&v, "note").unwrap_or(user.note.clone());
    let avatar = opt_str(&v, "avatar").unwrap_or(user.avatar.clone());
    let is_admin = jbool(&v, "is_admin")
        .or_else(|| jbool(&v, "isAdmin"))
        .map(|b| b as i64)
        .unwrap_or(user.is_admin);
    let status = jid(&v, "status").unwrap_or(user.status);
    if user.is_admin() && user.active() && (is_admin == 0 || status != 1) {
        if other_active_admins(&state.pool, id).await? == 0 {
            return Err(ApiError::bad_request("Cannot demote or disable the last active administrator"));
        }
    }
    let password_input = opt_str(&v, "password").filter(|s| !s.is_empty());
    let password_changed = password_input.is_some();
    let password_hash = match password_input {
        // Password changes invalidate tokens issued before the change, in the
        // same statement as the update itself.
        Some(pw) => auth::hash_password(pw).await?,
        None => user.password_hash.clone(),
    };
    sqlx::query("UPDATE users SET display_name = ?, email = ?, note = ?, avatar = ?, is_admin = ?, status = ?, password_hash = ?, token_valid_after = ?, token_version = token_version + ?, updated_at = ? WHERE id = ?")
        .bind(&display_name)
        .bind(&email)
        .bind(&note)
        .bind(&avatar)
        .bind(is_admin)
        .bind(status)
        .bind(&password_hash)
        .bind(if password_changed { now() } else { user.token_valid_after })
        .bind(if password_changed { 1 } else { 0 })
        .bind(now())
        .bind(id)
        .execute(&state.pool)
        .await?;
    if let Some(ids) = id_array(v.get("groups").or_else(|| v.get("group_ids"))) {
        set_user_groups(&state.pool, id, &ids).await?;
    }
    let updated = auth::find_user(&state.pool, id)
        .await?
        .ok_or_else(|| ApiError::not_found("User not found"))?;
    Ok(Json(user_payload(&state.pool, &updated).await?))
}

pub async fn delete_user(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    let admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    if admin.id == id {
        return Err(ApiError::bad_request("You cannot delete your own account"));
    }
    let user = auth::find_user(&state.pool, id)
        .await?
        .ok_or_else(|| ApiError::not_found("User not found"))?;
    if user.is_admin() && user.active() && other_active_admins(&state.pool, id).await? == 0 {
        return Err(ApiError::bad_request("Cannot delete the last active administrator"));
    }
    let mut tx = state.pool.begin().await?;
    sqlx::query("DELETE FROM group_members WHERE user_id = ?").bind(id).execute(&mut tx).await?;
    sqlx::query("DELETE FROM ab_shares WHERE subject_type = 'user' AND subject_id = ?").bind(id).execute(&mut tx).await?;
    sqlx::query("DELETE FROM peers WHERE ab_guid IN (SELECT guid FROM address_books WHERE owner_user_id = ? AND personal = 1)").bind(id).execute(&mut tx).await?;
    sqlx::query("DELETE FROM tags WHERE ab_guid IN (SELECT guid FROM address_books WHERE owner_user_id = ? AND personal = 1)").bind(id).execute(&mut tx).await?;
    sqlx::query("DELETE FROM address_books WHERE owner_user_id = ? AND personal = 1").bind(id).execute(&mut tx).await?;
    sqlx::query("UPDATE devices SET user_id = NULL WHERE user_id = ?").bind(id).execute(&mut tx).await?;
    sqlx::query("DELETE FROM totp_recovery WHERE user_id = ?").bind(id).execute(&mut tx).await?;
    sqlx::query("DELETE FROM users WHERE id = ?").bind(id).execute(&mut tx).await?;
    tx.commit().await?;
    Ok(ok_json())
}

pub async fn reset_password(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let user = auth::find_user(&state.pool, id)
        .await?
        .ok_or_else(|| ApiError::not_found("User not found"))?;
    let _ = user;
    let v: Value = parse_body(&body)?;
    let hash = auth::hash_password(jstr(&v, "password")).await?;
    // Invalidate tokens issued before this change, including any minted in the
    // same second: the monotonic version bumps atomically in the same statement.
    sqlx::query(
        "UPDATE users SET password_hash = ?, token_valid_after = ?, token_version = token_version + 1, updated_at = ? WHERE id = ?",
    )
    .bind(hash)
    .bind(now())
    .bind(now())
    .bind(id)
    .execute(&state.pool)
    .await?;
    Ok(ok_json())
}

pub async fn reset_2fa(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let user = auth::find_user(&state.pool, id)
        .await?
        .ok_or_else(|| ApiError::not_found("User not found"))?;
    let _ = user;
    sqlx::query("UPDATE users SET totp_secret = NULL, totp_pending = NULL, totp_enabled = 0, updated_at = ? WHERE id = ?")
        .bind(now())
        .bind(id)
        .execute(&state.pool)
        .await?;
    sqlx::query("DELETE FROM totp_recovery WHERE user_id = ?").bind(id).execute(&state.pool).await?;
    Ok(ok_json())
}

// ---------- groups ----------

async fn group_payload(pool: &SqlitePool, row: &sqlx::sqlite::SqliteRow) -> Result<Value, ApiError> {
    let id: i64 = row.try_get("id")?;
    let members = sqlx::query("SELECT user_id FROM group_members WHERE group_id = ? ORDER BY user_id")
        .bind(id)
        .fetch_all(pool)
        .await?;
    let user_ids: Vec<i64> = members.iter().filter_map(|r| r.try_get("user_id").ok()).collect();
    Ok(json!({
        "id": id,
        "name": row.try_get::<String, _>("name")?,
        "note": row.try_get::<String, _>("note")?,
        "created_at": row.try_get::<i64, _>("created_at")?,
        "user_ids": user_ids,
    }))
}

pub async fn list_groups(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let rows = sqlx::query("SELECT * FROM groups ORDER BY id").fetch_all(&state.pool).await?;
    let mut data = Vec::new();
    for row in &rows {
        data.push(group_payload(&state.pool, row).await?);
    }
    Ok(Json(json!({ "total": data.len(), "data": data })))
}

async fn set_group_members(pool: &SqlitePool, gid: i64, ids: &[i64]) -> Result<(), ApiError> {
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM group_members WHERE group_id = ?").bind(gid).execute(&mut tx).await?;
    for uid in ids {
        let exists = sqlx::query("SELECT 1 FROM users WHERE id = ?").bind(uid).fetch_optional(&mut tx).await?;
        if exists.is_some() {
            sqlx::query("INSERT OR IGNORE INTO group_members (group_id, user_id) VALUES (?, ?)")
                .bind(gid)
                .bind(uid)
                .execute(&mut tx)
                .await?;
        }
    }
    tx.commit().await?;
    Ok(())
}

pub async fn create_group(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let v: Value = parse_body(&body)?;
    let name = jstr(&v, "name").trim().to_string();
    if name.is_empty() || name.len() > 128 {
        return Err(ApiError::bad_request("Group name must be 1-128 characters"));
    }
    let res = sqlx::query("INSERT INTO groups (name, note, created_at) VALUES (?, ?, ?)")
        .bind(&name)
        .bind(jstr(&v, "note"))
        .bind(now())
        .execute(&state.pool)
        .await;
    let id = match res {
        Ok(done) => done.last_insert_rowid(),
        Err(err) => {
            if err.to_string().contains("UNIQUE") {
                return Err(ApiError::conflict("Group name already exists"));
            }
            return Err(err.into());
        }
    };
    if let Some(ids) = id_array(v.get("user_ids")) {
        set_group_members(&state.pool, id, &ids).await?;
    }
    let row = sqlx::query("SELECT * FROM groups WHERE id = ?").bind(id).fetch_one(&state.pool).await?;
    Ok(Json(group_payload(&state.pool, &row).await?))
}

pub async fn update_group(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let v: Value = parse_body(&body)?;
    let row = sqlx::query("SELECT * FROM groups WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::not_found("Group not found"))?;
    let name = opt_str(&v, "name").unwrap_or(row.try_get("name")?);
    let note = opt_str(&v, "note").unwrap_or(row.try_get("note")?);
    if name.trim().is_empty() || name.len() > 128 {
        return Err(ApiError::bad_request("Group name must be 1-128 characters"));
    }
    let res = sqlx::query("UPDATE groups SET name = ?, note = ? WHERE id = ?")
        .bind(&name)
        .bind(&note)
        .bind(id)
        .execute(&state.pool)
        .await;
    if let Err(err) = res {
        if err.to_string().contains("UNIQUE") {
            return Err(ApiError::conflict("Group name already exists"));
        }
        return Err(err.into());
    }
    if let Some(ids) = id_array(v.get("user_ids")) {
        set_group_members(&state.pool, id, &ids).await?;
    }
    let row = sqlx::query("SELECT * FROM groups WHERE id = ?").bind(id).fetch_one(&state.pool).await?;
    Ok(Json(group_payload(&state.pool, &row).await?))
}

pub async fn delete_group(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let mut tx = state.pool.begin().await?;
    sqlx::query("DELETE FROM group_members WHERE group_id = ?").bind(id).execute(&mut tx).await?;
    sqlx::query("DELETE FROM ab_shares WHERE subject_type = 'group' AND subject_id = ?").bind(id).execute(&mut tx).await?;
    sqlx::query("UPDATE devices SET group_id = NULL WHERE group_id = ?").bind(id).execute(&mut tx).await?;
    let res = sqlx::query("DELETE FROM groups WHERE id = ?").bind(id).execute(&mut tx).await?;
    tx.commit().await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found("Group not found"));
    }
    Ok(ok_json())
}

// ---------- devices ----------

async fn name_maps(pool: &SqlitePool) -> Result<(HashMap<i64, String>, HashMap<i64, String>), ApiError> {
    let mut users = HashMap::new();
    for row in sqlx::query("SELECT id, name FROM users").fetch_all(pool).await? {
        let id: i64 = row.try_get("id")?;
        let name: String = row.try_get("name")?;
        users.insert(id, name);
    }
    let mut groups = HashMap::new();
    for row in sqlx::query("SELECT id, name FROM groups").fetch_all(pool).await? {
        let id: i64 = row.try_get("id")?;
        let name: String = row.try_get("name")?;
        groups.insert(id, name);
    }
    Ok((users, groups))
}

fn device_json(
    row: &sqlx::sqlite::SqliteRow,
    users: &HashMap<i64, String>,
    groups: &HashMap<i64, String>,
) -> Value {
    let online: i64 = row.try_get("online").unwrap_or(0);
    let last_seen: i64 = row.try_get("last_seen").unwrap_or(0);
    let updated_at: i64 = row.try_get("updated_at").unwrap_or(0);
    let online = client::is_online(online, last_seen.max(updated_at));
    let user_id: Option<i64> = row.try_get("user_id").unwrap_or(None);
    let group_id: Option<i64> = row.try_get("group_id").unwrap_or(None);
    let info: Value = row
        .try_get::<String, _>("info_json")
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .unwrap_or_else(|| json!({}));
    let sysinfo: Value = row
        .try_get::<Option<String>, _>("sysinfo_text")
        .unwrap_or(None)
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .unwrap_or(Value::Null);
    let strategy: Value = row
        .try_get::<Option<String>, _>("strategy_json")
        .unwrap_or(None)
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .unwrap_or(Value::Null);
    json!({
        "id": row.try_get::<String, _>("id").unwrap_or_default(),
        "uuid": row.try_get::<String, _>("uuid").unwrap_or_default(),
        "name": row.try_get::<String, _>("name").unwrap_or_default(),
        "hostname": row.try_get::<String, _>("hostname").unwrap_or_default(),
        "os": row.try_get::<String, _>("os").unwrap_or_default(),
        "platform": row.try_get::<String, _>("platform").unwrap_or_default(),
        "username": row.try_get::<String, _>("username").unwrap_or_default(),
        "version": row.try_get::<String, _>("version").unwrap_or_default(),
        "user_id": user_id,
        "user_name": user_id.and_then(|id| users.get(&id).cloned()).unwrap_or_default(),
        "group_id": group_id,
        "group_name": group_id.and_then(|id| groups.get(&id).cloned()).unwrap_or_default(),
        "note": row.try_get::<String, _>("note").unwrap_or_default(),
        "online": online,
        "disabled": row.try_get::<i64, _>("disabled").unwrap_or(0) != 0,
        "last_seen": last_seen,
        "created_at": row.try_get::<i64, _>("created_at").unwrap_or(0),
        "updated_at": updated_at,
        "ip": row.try_get::<String, _>("ip").unwrap_or_default(),
        "info": info,
        "sysinfo": sysinfo,
        "strategy": strategy,
        "strategy_ver": row.try_get::<i64, _>("strategy_ver").unwrap_or(0),
        "strategy_updated_at": row.try_get::<i64, _>("strategy_updated_at").unwrap_or(0),
    })
}

async fn load_device(pool: &SqlitePool, id: &str) -> Result<Value, ApiError> {
    let row = sqlx::query("SELECT * FROM devices WHERE id = ?")
        .bind(id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| ApiError::not_found("Device not found"))?;
    let (users, groups) = name_maps(pool).await?;
    Ok(device_json(&row, &users, &groups))
}

pub async fn list_devices(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Query(q): Query<PageParams>,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let rows = sqlx::query("SELECT * FROM devices ORDER BY last_seen DESC, id")
        .fetch_all(&state.pool)
        .await?;
    let (users, groups) = name_maps(&state.pool).await?;
    let (_, _, offset, size) = q.slice();
    let search = q.search.unwrap_or_default().to_lowercase();
    let online_filter = q.online.unwrap_or_default();
    let mut data = Vec::new();
    for row in &rows {
        let item = device_json(row, &users, &groups);
        if !search.is_empty() {
            let hay = format!(
                "{} {} {} {} {}",
                item.get("id").and_then(|x| x.as_str()).unwrap_or(""),
                item.get("name").and_then(|x| x.as_str()).unwrap_or(""),
                item.get("hostname").and_then(|x| x.as_str()).unwrap_or(""),
                item.get("username").and_then(|x| x.as_str()).unwrap_or(""),
                item.get("note").and_then(|x| x.as_str()).unwrap_or("")
            )
            .to_lowercase();
            if !hay.contains(&search) {
                continue;
            }
        }
        if !online_filter.is_empty() {
            let is_online = item.get("online").and_then(|x| x.as_bool()).unwrap_or(false);
            if (online_filter == "true" && !is_online) || (online_filter == "false" && is_online) {
                continue;
            }
        }
        if let Some(gid) = q.group_id {
            if item.get("group_id").and_then(|x| x.as_i64()) != Some(gid) {
                continue;
            }
        }
        if let Some(uid) = q.user_id {
            if item.get("user_id").and_then(|x| x.as_i64()) != Some(uid) {
                continue;
            }
        }
        data.push(item);
    }
    let total = data.len();
    let data: Vec<Value> = data.into_iter().skip(offset).take(size).collect();
    Ok(Json(json!({ "total": total, "data": data })))
}

pub async fn get_device(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    Ok(Json(load_device(&state.pool, &id).await?))
}

pub async fn update_device(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let _ = load_device(&state.pool, &id).await?;
    let v: Value = parse_body(&body)?;
    let row = sqlx::query("SELECT * FROM devices WHERE id = ?").bind(&id).fetch_one(&state.pool).await?;
    let name = opt_str(&v, "name").unwrap_or(row.try_get("name")?);
    let hostname = opt_str(&v, "hostname").unwrap_or(row.try_get("hostname")?);
    let note = opt_str(&v, "note").unwrap_or(row.try_get("note")?);
    let disabled = jbool(&v, "disabled").map(|b| b as i64).unwrap_or(row.try_get("disabled")?);
    let group_id: Option<i64> = match v.get("group_id") {
        Some(Value::Null) => None,
        Some(x) => x.as_i64(),
        None => row.try_get("group_id")?,
    };
    let user_id: Option<i64> = match v.get("user_id") {
        Some(Value::Null) => None,
        Some(x) => x.as_i64(),
        None => row.try_get("user_id")?,
    };
    if let Some(gid) = group_id {
        let exists = sqlx::query("SELECT 1 FROM groups WHERE id = ?").bind(gid).fetch_optional(&state.pool).await?;
        if exists.is_none() {
            return Err(ApiError::bad_request("Group not found"));
        }
    }
    if let Some(uid) = user_id {
        let exists = auth::find_user(&state.pool, uid).await?;
        if exists.is_none() {
            return Err(ApiError::bad_request("User not found"));
        }
    }
    sqlx::query("UPDATE devices SET name = ?, hostname = ?, note = ?, disabled = ?, group_id = ?, user_id = ?, updated_at = ? WHERE id = ?")
        .bind(&name)
        .bind(&hostname)
        .bind(&note)
        .bind(disabled)
        .bind(group_id)
        .bind(user_id)
        .bind(now())
        .bind(&id)
        .execute(&state.pool)
        .await?;
    Ok(Json(load_device(&state.pool, &id).await?))
}

pub async fn delete_device(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let res = sqlx::query("DELETE FROM devices WHERE id = ?").bind(&id).execute(&state.pool).await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found("Device not found"));
    }
    sqlx::query("DELETE FROM peers WHERE id = ?").bind(&id).execute(&state.pool).await?;
    Ok(ok_json())
}

pub async fn set_device_strategy(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let row = sqlx::query("SELECT strategy_ver, strategy_updated_at FROM devices WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::not_found("Device not found"))?;
    let raw: Value = parse_body(&body)?;
    let strategy = raw.get("strategy").cloned().unwrap_or(raw);
    if !strategy.is_object() {
        return Err(ApiError::bad_request("Strategy must be a JSON object"));
    }
    let ver: i64 = row.try_get("strategy_ver")?;
    let old_at: i64 = row.try_get("strategy_updated_at")?;
    let at = now().max(old_at + 1);
    let text = serde_json::to_string(&strategy)?;
    sqlx::query("UPDATE devices SET strategy_json = ?, strategy_ver = ?, strategy_updated_at = ?, updated_at = ? WHERE id = ?")
        .bind(&text)
        .bind(ver + 1)
        .bind(at)
        .bind(now())
        .bind(&id)
        .execute(&state.pool)
        .await?;
    Ok(Json(json!({ "strategy_ver": ver + 1, "modified_at": at })))
}

// ---------- address books ----------

async fn address_book_json(pool: &SqlitePool, row: &sqlx::sqlite::SqliteRow, detailed: bool) -> Result<Value, ApiError> {
    let guid: String = row.try_get("guid")?;
    let owner_id: i64 = row.try_get("owner_user_id")?;
    let owner_name = auth::find_user(pool, owner_id).await?.map(|u| u.name).unwrap_or_default();
    let peers_count = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM peers WHERE ab_guid = ?")
        .bind(&guid)
        .fetch_one(pool)
        .await?;
    let shares_count = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM ab_shares WHERE ab_guid = ?")
        .bind(&guid)
        .fetch_one(pool)
        .await?;
    let mut out = json!({
        "guid": guid,
        "name": row.try_get::<String, _>("name")?,
        "owner": row.try_get::<String, _>("owner")?,
        "owner_user_id": owner_id,
        "owner_name": owner_name,
        "note": row.try_get::<String, _>("note")?,
        "rule": row.try_get::<i64, _>("rule")?,
        "shared": row.try_get::<i64, _>("shared")? != 0,
        "personal": row.try_get::<i64, _>("personal")? != 0,
        "created_at": row.try_get::<i64, _>("created_at")?,
        "updated_at": row.try_get::<i64, _>("updated_at")?,
        "peers_count": peers_count,
        "shares_count": shares_count,
    });
    if detailed {
        let peer_rows = sqlx::query("SELECT * FROM peers WHERE ab_guid = ? ORDER BY id")
            .bind(&guid)
            .fetch_all(pool)
            .await?;
        let peers: Vec<Value> = peer_rows
            .iter()
            .map(|r| {
                let tags: Vec<String> = r
                    .try_get::<String, _>("tags_json")
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or_default();
                json!({
                    "id": r.try_get::<String, _>("id").unwrap_or_default(),
                    "alias": r.try_get::<String, _>("alias").unwrap_or_default(),
                    "hash": r.try_get::<String, _>("hash").unwrap_or_default(),
                    "password": r.try_get::<String, _>("password").unwrap_or_default(),
                    "username": r.try_get::<String, _>("username").unwrap_or_default(),
                    "hostname": r.try_get::<String, _>("hostname").unwrap_or_default(),
                    "platform": r.try_get::<String, _>("platform").unwrap_or_default(),
                    "tags": tags,
                    "note": r.try_get::<String, _>("note").unwrap_or_default(),
                    "forceAlwaysRelay": r.try_get::<i64, _>("force_always_relay").unwrap_or(0) != 0,
                    "rdpPort": r.try_get::<i64, _>("rdp_port").unwrap_or(0),
                    "rdpUsername": r.try_get::<String, _>("rdp_username").unwrap_or_default(),
                    "loginName": r.try_get::<String, _>("login_name").unwrap_or_default(),
                    "updated_at": r.try_get::<i64, _>("updated_at").unwrap_or(0),
                })
            })
            .collect();
        let share_rows = sqlx::query("SELECT * FROM ab_shares WHERE ab_guid = ? ORDER BY subject_type, subject_id")
            .bind(&guid)
            .fetch_all(pool)
            .await?;
        let shares: Vec<Value> = share_rows
            .iter()
            .map(|r| {
                json!({
                    "subject_type": r.try_get::<String, _>("subject_type").unwrap_or_default(),
                    "subject_id": r.try_get::<i64, _>("subject_id").unwrap_or(0),
                    "rule": r.try_get::<i64, _>("rule").unwrap_or(0),
                })
            })
            .collect();
        let tag_rows = sqlx::query("SELECT name, color FROM tags WHERE ab_guid = ? ORDER BY name")
            .bind(&guid)
            .fetch_all(pool)
            .await?;
        let tags: Vec<Value> = tag_rows
            .iter()
            .map(|r| {
                json!({
                    "name": r.try_get::<String, _>("name").unwrap_or_default(),
                    "color": r.try_get::<i64, _>("color").unwrap_or(0),
                })
            })
            .collect();
        if let Some(obj) = out.as_object_mut() {
            obj.insert("peers".into(), json!(peers));
            obj.insert("shares".into(), json!(shares));
            obj.insert("tags".into(), json!(tags));
        }
    }
    Ok(out)
}

pub async fn list_address_books(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let rows = sqlx::query("SELECT * FROM address_books ORDER BY created_at, guid").fetch_all(&state.pool).await?;
    let mut data = Vec::new();
    for row in &rows {
        data.push(address_book_json(&state.pool, row, false).await?);
    }
    Ok(Json(json!({ "total": data.len(), "data": data })))
}

pub async fn get_address_book(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(guid): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let row = sqlx::query("SELECT * FROM address_books WHERE guid = ?")
        .bind(&guid)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::not_found("Address book not found"))?;
    Ok(Json(address_book_json(&state.pool, &row, true).await?))
}

async fn resolve_owner(pool: &SqlitePool, owner_user_id: Option<i64>) -> Result<(i64, String), ApiError> {
    match owner_user_id {
        Some(id) if id > 0 => {
            let user = auth::find_user(pool, id)
                .await?
                .ok_or_else(|| ApiError::bad_request("Owner user not found"))?;
            Ok((id, user.name))
        }
        _ => Ok((0, String::new())),
    }
}

pub async fn create_address_book(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let v: Value = parse_body(&body)?;
    let name = jstr(&v, "name").trim().to_string();
    if name.is_empty() || name.len() > 128 {
        return Err(ApiError::bad_request("Address book name must be 1-128 characters"));
    }
    let (owner_id, owner_name) = resolve_owner(&state.pool, jid(&v, "owner_user_id")).await?;
    let guid = uuid::Uuid::new_v4().to_string();
    let ts = now();
    let rule = jid(&v, "rule").unwrap_or(3).clamp(0, 3);
    sqlx::query("INSERT INTO address_books (guid, name, owner, owner_user_id, note, rule, shared, personal, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)")
        .bind(&guid)
        .bind(&name)
        .bind(&owner_name)
        .bind(owner_id)
        .bind(jstr(&v, "note"))
        .bind(rule)
        .bind(jbool(&v, "shared").unwrap_or(false) as i64)
        .bind(ts)
        .bind(ts)
        .execute(&state.pool)
        .await?;
    let row = sqlx::query("SELECT * FROM address_books WHERE guid = ?").bind(&guid).fetch_one(&state.pool).await?;
    Ok(Json(address_book_json(&state.pool, &row, false).await?))
}

pub async fn update_address_book(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(guid): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let v: Value = parse_body(&body)?;
    let row = sqlx::query("SELECT * FROM address_books WHERE guid = ?")
        .bind(&guid)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::not_found("Address book not found"))?;
    let name = opt_str(&v, "name").unwrap_or(row.try_get("name")?);
    if name.trim().is_empty() || name.len() > 128 {
        return Err(ApiError::bad_request("Address book name must be 1-128 characters"));
    }
    let note = opt_str(&v, "note").unwrap_or(row.try_get("note")?);
    let rule = jid(&v, "rule").unwrap_or(row.try_get("rule")?).clamp(0, 3);
    let shared = jbool(&v, "shared").map(|b| b as i64).unwrap_or(row.try_get("shared")?);
    let (owner_id, owner_name) = match jid(&v, "owner_user_id") {
        Some(id) => resolve_owner(&state.pool, Some(id)).await?,
        None => (row.try_get("owner_user_id")?, row.try_get("owner")?),
    };
    sqlx::query("UPDATE address_books SET name = ?, note = ?, rule = ?, shared = ?, owner = ?, owner_user_id = ?, updated_at = ? WHERE guid = ?")
        .bind(&name)
        .bind(&note)
        .bind(rule)
        .bind(shared)
        .bind(&owner_name)
        .bind(owner_id)
        .bind(now())
        .bind(&guid)
        .execute(&state.pool)
        .await?;
    let row = sqlx::query("SELECT * FROM address_books WHERE guid = ?").bind(&guid).fetch_one(&state.pool).await?;
    Ok(Json(address_book_json(&state.pool, &row, true).await?))
}

pub async fn delete_address_book(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(guid): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    // Delete children first, then the book itself: a failure leaves nothing
    // dangling that references a removed address book.
    let mut tx = state.pool.begin().await?;
    sqlx::query("DELETE FROM peers WHERE ab_guid = ?").bind(&guid).execute(&mut tx).await?;
    sqlx::query("DELETE FROM tags WHERE ab_guid = ?").bind(&guid).execute(&mut tx).await?;
    sqlx::query("DELETE FROM ab_shares WHERE ab_guid = ?").bind(&guid).execute(&mut tx).await?;
    let res = sqlx::query("DELETE FROM address_books WHERE guid = ?").bind(&guid).execute(&mut tx).await?;
    tx.commit().await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found("Address book not found"));
    }
    Ok(ok_json())
}

async fn validate_subject(pool: &SqlitePool, subject_type: &str, subject_id: i64) -> Result<(), ApiError> {
    let exists = match subject_type {
        "user" => auth::find_user(pool, subject_id).await?.is_some(),
        "group" => sqlx::query("SELECT 1 FROM groups WHERE id = ?").bind(subject_id).fetch_optional(pool).await?.is_some(),
        _ => return Err(ApiError::bad_request("subject_type must be user or group")),
    };
    if !exists {
        return Err(ApiError::bad_request("Share subject not found"));
    }
    Ok(())
}

pub async fn share_address_book(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(guid): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let v: Value = parse_body(&body)?;
    let ab = sqlx::query("SELECT 1 FROM address_books WHERE guid = ?").bind(&guid).fetch_optional(&state.pool).await?;
    if ab.is_none() {
        return Err(ApiError::not_found("Address book not found"));
    }
    let subject_type = jstr(&v, "subject_type");
    let subject_id = jid(&v, "subject_id").ok_or_else(|| ApiError::bad_request("subject_id is required"))?;
    validate_subject(&state.pool, &subject_type, subject_id).await?;
    let rule = jid(&v, "rule").unwrap_or(1).clamp(1, 3);
    sqlx::query("INSERT INTO ab_shares (ab_guid, subject_type, subject_id, rule) VALUES (?, ?, ?, ?) ON CONFLICT(ab_guid, subject_type, subject_id) DO UPDATE SET rule = excluded.rule")
        .bind(&guid)
        .bind(&subject_type)
        .bind(subject_id)
        .bind(rule)
        .execute(&state.pool)
        .await?;
    sqlx::query("UPDATE address_books SET shared = 1, updated_at = ? WHERE guid = ?")
        .bind(now())
        .bind(&guid)
        .execute(&state.pool)
        .await?;
    Ok(ok_json())
}

pub async fn unshare_address_book(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(guid): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let v: Value = parse_body(&body)?;
    let subject_type = jstr(&v, "subject_type");
    let subject_id = jid(&v, "subject_id").ok_or_else(|| ApiError::bad_request("subject_id is required"))?;
    sqlx::query("DELETE FROM ab_shares WHERE ab_guid = ? AND subject_type = ? AND subject_id = ?")
        .bind(&guid)
        .bind(&subject_type)
        .bind(subject_id)
        .execute(&state.pool)
        .await?;
    Ok(ok_json())
}

pub async fn create_peer(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(guid): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let ab = sqlx::query("SELECT 1 FROM address_books WHERE guid = ?").bind(&guid).fetch_optional(&state.pool).await?;
    if ab.is_none() {
        return Err(ApiError::not_found("Address book not found"));
    }
    let v: Value = parse_body(&body)?;
    client::insert_or_update_peer(&state.pool, &guid, &v, true).await?;
    Ok(ok_json())
}

pub async fn update_peer(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path((guid, id)): Path<(String, String)>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let exists = sqlx::query("SELECT 1 FROM peers WHERE ab_guid = ? AND id = ?")
        .bind(&guid)
        .bind(&id)
        .fetch_optional(&state.pool)
        .await?;
    if exists.is_none() {
        return Err(ApiError::not_found("Peer not found"));
    }
    let mut v: Value = parse_body(&body)?;
    if let Some(obj) = v.as_object_mut() {
        obj.insert("id".into(), json!(id));
    }
    client::insert_or_update_peer(&state.pool, &guid, &v, false).await?;
    Ok(ok_json())
}

pub async fn delete_peer(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(guid): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let id = q.get("id").cloned().ok_or_else(|| ApiError::bad_request("Peer id is required"))?;
    let res = sqlx::query("DELETE FROM peers WHERE ab_guid = ? AND id = ?")
        .bind(&guid)
        .bind(&id)
        .execute(&state.pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found("Peer not found"));
    }
    Ok(ok_json())
}

// ---------- audit ----------

fn audit_row(row: &sqlx::sqlite::SqliteRow) -> Value {
    let data: Value = row
        .try_get::<String, _>("data_json")
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .unwrap_or_else(|| json!({}));
    json!({
        "id": row.try_get::<i64, _>("id").unwrap_or(0),
        "guid": row.try_get::<String, _>("guid").unwrap_or_default(),
        "typ": row.try_get::<String, _>("typ").unwrap_or_default(),
        "action": row.try_get::<String, _>("action").unwrap_or_default(),
        "user_id": row.try_get::<Option<i64>, _>("user_id").unwrap_or(None),
        "user_name": row.try_get::<String, _>("user_name").ok(),
        "device_id": row.try_get::<Option<String>, _>("device_id").unwrap_or(None),
        "peer_id": row.try_get::<Option<String>, _>("peer_id").unwrap_or(None),
        "ip": row.try_get::<String, _>("ip").unwrap_or_default(),
        "data": data,
        "note": row.try_get::<String, _>("note").unwrap_or_default(),
        "created_at": row.try_get::<i64, _>("created_at").unwrap_or(0),
    })
}

pub async fn list_audit(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Query(q): Query<PageParams>,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let rows = sqlx::query("SELECT a.*, u.name AS user_name FROM audit_logs a LEFT JOIN users u ON u.id = a.user_id ORDER BY a.id DESC LIMIT 5000")
        .fetch_all(&state.pool)
        .await?;
    let (_, _, offset, size) = q.slice();
    let typ = q.typ.unwrap_or_default();
    let search = q.search.unwrap_or_default().to_lowercase();
    let mut data = Vec::new();
    for row in &rows {
        if !typ.is_empty() && row.try_get::<String, _>("typ").unwrap_or_default() != typ {
            continue;
        }
        let item = audit_row(row);
        if !search.is_empty() {
            let hay = item.to_string().to_lowercase();
            if !hay.contains(&search) {
                continue;
            }
        }
        data.push(item);
    }
    let total = data.len();
    let data: Vec<Value> = data.into_iter().skip(offset).take(size).collect();
    Ok(Json(json!({ "total": total, "data": data })))
}

// ---------- settings ----------

async fn get_settings_value(pool: &SqlitePool) -> Result<Value, ApiError> {
    let rows = sqlx::query("SELECT key, value FROM settings WHERE key != 'jwt_secret'")
        .fetch_all(pool)
        .await?;
    let mut map = Map::new();
    for row in &rows {
        let key: String = row.try_get("key")?;
        let value: String = row.try_get("value")?;
        let parsed = match key.as_str() {
            "strategy_json" => serde_json::from_str::<Value>(&value).unwrap_or_else(|_| json!({})),
            "oidc_providers" | "ldap_config" | "relay_servers" => serde_json::from_str::<Value>(&value).unwrap_or_else(|_| json!([])),
            "allow_registration" => json!(value == "true"),
            "max_peer_one_ab" => json!(value.parse::<i64>().unwrap_or(1000)),
            _ => json!(value),
        };
        map.insert(key, parsed);
    }
    let strategy = map.remove("strategy_json").unwrap_or_else(|| json!({"config_options": {}, "extra": {}}));
    let oidc = map.remove("oidc_providers").unwrap_or_else(|| json!([]));
    let ldap = map.remove("ldap_config").unwrap_or_else(|| json!({}));
    let relays = map.remove("relay_servers").unwrap_or_else(|| json!([]));
    Ok(json!({
        "site_name": map.get("site_name").cloned().unwrap_or_else(|| json!("RustDesk Console")),
        "allow_registration": map.get("allow_registration").cloned().unwrap_or_else(|| json!(false)),
        "max_peer_one_ab": map.get("max_peer_one_ab").cloned().unwrap_or_else(|| json!(1000)),
        "strategy": strategy,
        "oidc_providers": oidc,
        "ldap": ldap,
        "relay_servers": relays,
    }))
}

pub async fn get_settings(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    Ok(Json(get_settings_value(&state.pool).await?))
}

pub async fn update_settings(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let v: Value = parse_body(&body)?;
    if let Some(site_name) = v.get("site_name").and_then(|x| x.as_str()) {
        if site_name.len() > 128 {
            return Err(ApiError::bad_request("Site name is too long"));
        }
        super::schema::set_setting(&state.pool, "site_name", site_name).await?;
    }
    if let Some(allow) = jbool(&v, "allow_registration") {
        super::schema::set_setting(&state.pool, "allow_registration", if allow { "true" } else { "false" }).await?;
    }
    if let Some(max) = jid(&v, "max_peer_one_ab") {
        if !(1..=100000).contains(&max) {
            return Err(ApiError::bad_request("max_peer_one_ab is out of range"));
        }
        super::schema::set_setting(&state.pool, "max_peer_one_ab", &max.to_string()).await?;
    }
    if let Some(strategy) = v.get("strategy").or_else(|| v.get("strategy_json")) {
        let strategy = if let Some(s) = strategy.as_str() {
            serde_json::from_str::<Value>(s).map_err(|_| ApiError::bad_request("Invalid strategy JSON"))?
        } else {
            strategy.clone()
        };
        if !strategy.is_object() {
            return Err(ApiError::bad_request("Strategy must be a JSON object"));
        }
        super::schema::set_setting(&state.pool, "strategy_json", &serde_json::to_string(&strategy)?).await?;
    }
    if let Some(providers) = v.get("oidc_providers") {
        if !providers.is_array() {
            return Err(ApiError::bad_request("oidc_providers must be an array"));
        }
        super::schema::set_setting(&state.pool, "oidc_providers", &serde_json::to_string(providers)?).await?;
    }
    if let Some(ldap) = v.get("ldap").or_else(|| v.get("ldap_config")) {
        if !ldap.is_object() {
            return Err(ApiError::bad_request("ldap must be an object"));
        }
        super::schema::set_setting(&state.pool, "ldap_config", &serde_json::to_string(ldap)?).await?;
    }
    if let Some(relays) = v.get("relay_servers") {
        if !relays.is_array() {
            return Err(ApiError::bad_request("relay_servers must be an array"));
        }
        super::schema::set_setting(&state.pool, "relay_servers", &serde_json::to_string(relays)?).await?;
    }
    Ok(Json(get_settings_value(&state.pool).await?))
}

// ---------- relays ----------

async fn relay_payload(row: &sqlx::sqlite::SqliteRow) -> Result<Value, ApiError> {
    Ok(json!({
        "id": row.try_get::<i64, _>("id")?,
        "host": row.try_get::<String, _>("host")?,
        "port": row.try_get::<i64, _>("port")?,
        "region": row.try_get::<String, _>("region")?,
        "enabled": row.try_get::<i64, _>("enabled")? != 0,
        "created_at": row.try_get::<i64, _>("created_at")?,
    }))
}

async fn sync_relays_setting(pool: &SqlitePool) -> Result<(), ApiError> {
    let rows = sqlx::query("SELECT host, port, region FROM relays WHERE enabled = 1 ORDER BY id")
        .fetch_all(pool)
        .await?;
    let list: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "host": r.try_get::<String, _>("host").unwrap_or_default(),
                "port": r.try_get::<i64, _>("port").unwrap_or(21117),
                "region": r.try_get::<String, _>("region").unwrap_or_default(),
            })
        })
        .collect();
    super::schema::set_setting(pool, "relay_servers", &serde_json::to_string(&list)?).await?;
    apply_relays_to_runtime(pool).await?;
    Ok(())
}

pub(crate) async fn apply_relays_to_runtime(pool: &SqlitePool) -> Result<(), ApiError> {
    let rows = sqlx::query("SELECT host, port FROM relays WHERE enabled = 1 ORDER BY id")
        .fetch_all(pool)
        .await?;
    let servers = rows
        .iter()
        .filter_map(|r| {
            let host = r.try_get::<String, _>("host").ok()?;
            let port = r.try_get::<i64, _>("port").ok().unwrap_or(21117);
            Some(format!("{}:{}", host.trim(), port))
        })
        .collect();
    crate::rendezvous_server::set_api_relay_servers(servers);
    Ok(())
}

pub async fn list_relays(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let rows = sqlx::query("SELECT * FROM relays ORDER BY id").fetch_all(&state.pool).await?;
    let mut data = Vec::new();
    for row in &rows {
        data.push(relay_payload(row).await?);
    }
    Ok(Json(json!({ "total": data.len(), "data": data })))
}

fn relay_fields(v: &Value) -> Result<(String, i64, String, i64), ApiError> {
    let host = jstr(v, "host").trim().to_string();
    if host.is_empty() || host.len() > 255 || host.chars().any(|c| c.is_whitespace()) {
        return Err(ApiError::bad_request("Relay host is required"));
    }
    let port = jid(v, "port").unwrap_or(21117);
    if !(1..=65535).contains(&port) {
        return Err(ApiError::bad_request("Relay port is out of range"));
    }
    let region = jstr(v, "region").trim().to_string();
    if region.len() > 64 {
        return Err(ApiError::bad_request("Region is too long"));
    }
    let enabled = jbool(v, "enabled").unwrap_or(true) as i64;
    Ok((host, port, region, enabled))
}

pub async fn create_relay(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let v: Value = parse_body(&body)?;
    let (host, port, region, enabled) = relay_fields(&v)?;
    let done = sqlx::query("INSERT INTO relays (host, port, region, enabled, created_at) VALUES (?, ?, ?, ?, ?)")
        .bind(&host)
        .bind(port)
        .bind(&region)
        .bind(enabled)
        .bind(now())
        .execute(&state.pool)
        .await?;
    let id = done.last_insert_rowid();
    sync_relays_setting(&state.pool).await?;
    let row = sqlx::query("SELECT * FROM relays WHERE id = ?").bind(id).fetch_one(&state.pool).await?;
    Ok(Json(relay_payload(&row).await?))
}

pub async fn update_relay(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let v: Value = parse_body(&body)?;
    let row = sqlx::query("SELECT * FROM relays WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::not_found("Relay not found"))?;
    let mut merged = json!({
        "host": row.try_get::<String, _>("host")?,
        "port": row.try_get::<i64, _>("port")?,
        "region": row.try_get::<String, _>("region")?,
        "enabled": row.try_get::<i64, _>("enabled")? != 0,
    });
    if let (Some(obj), Some(input)) = (merged.as_object_mut(), v.as_object()) {
        for (k, val) in input {
            obj.insert(k.clone(), val.clone());
        }
    }
    let (host, port, region, enabled) = relay_fields(&merged)?;
    sqlx::query("UPDATE relays SET host = ?, port = ?, region = ?, enabled = ? WHERE id = ?")
        .bind(&host)
        .bind(port)
        .bind(&region)
        .bind(enabled)
        .bind(id)
        .execute(&state.pool)
        .await?;
    sync_relays_setting(&state.pool).await?;
    let row = sqlx::query("SELECT * FROM relays WHERE id = ?").bind(id).fetch_one(&state.pool).await?;
    Ok(Json(relay_payload(&row).await?))
}

pub async fn delete_relay(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let res = sqlx::query("DELETE FROM relays WHERE id = ?").bind(id).execute(&state.pool).await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found("Relay not found"));
    }
    sync_relays_setting(&state.pool).await?;
    Ok(ok_json())
}

// ---------- deploy tokens ----------

pub async fn list_deploy_tokens(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let rows = sqlx::query("SELECT id, name, expires_at, revoked, created_at FROM deploy_tokens ORDER BY id DESC")
        .fetch_all(&state.pool)
        .await?;
    let ts = now();
    let data: Vec<Value> = rows
        .iter()
        .map(|r| {
            let expires_at: i64 = r.try_get("expires_at").unwrap_or(0);
            let revoked: i64 = r.try_get("revoked").unwrap_or(0);
            json!({
                "id": r.try_get("id").unwrap_or(0),
                "name": r.try_get::<String, _>("name").unwrap_or_default(),
                "expires_at": expires_at,
                "expired": expires_at > 0 && expires_at < ts,
                "revoked": revoked != 0,
                "created_at": r.try_get::<i64, _>("created_at").unwrap_or(0),
            })
        })
        .collect();
    Ok(Json(json!({ "total": data.len(), "data": data })))
}

pub async fn create_deploy_token(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let v: Value = parse_optional_body(&body)?;
    let name = jstr(&v, "name");
    let days = jid(&v, "expires_in_days").unwrap_or(30);
    if !(1..=3650).contains(&days) {
        return Err(ApiError::bad_request("expires_in_days is out of range"));
    }
    let token = format!("rdt_{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
    let hash = sha256_hex(&token);
    let expires_at = now() + days * 86400;
    let done = sqlx::query("INSERT INTO deploy_tokens (name, token_hash, created_by, expires_at, revoked, created_at) VALUES (?, ?, ?, ?, 0, ?)")
        .bind(&name)
        .bind(&hash)
        .bind(admin.id)
        .bind(expires_at)
        .bind(now())
        .execute(&state.pool)
        .await?;
    let id = done.last_insert_rowid();
    Ok(Json(json!({
        "id": id,
        "name": name,
        "token": token,
        "expires_at": expires_at,
    })))
}

pub async fn revoke_deploy_token(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let res = sqlx::query("UPDATE deploy_tokens SET revoked = 1 WHERE id = ?")
        .bind(id)
        .execute(&state.pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found("Deploy token not found"));
    }
    Ok(ok_json())
}

// ---------- custom client generator ----------

#[derive(Deserialize, Default)]
pub struct ClientGeneratorQuery {
    server: Option<String>,
    relay: Option<String>,
    api: Option<String>,
    name: Option<String>,
}

fn valid_host(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']' | '_'))
}

fn valid_api_url(s: &str) -> bool {
    (s.starts_with("http://") || s.starts_with("https://"))
        && s.len() <= 256
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '/' | '.' | '-' | '_' | '[' | ']'))
}

fn valid_client_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn strip_web_port(authority: &str) -> &str {
    if let Some((host, port)) = authority.rsplit_once(':') {
        if port == "21114" || port == "80" || port == "443" {
            return host;
        }
    }
    authority
}

fn read_relay_public_key() -> String {
    if let Ok(key) = std::env::var("RUSTDESK_PUBLIC_KEY") {
        let key = key.trim().to_owned();
        if !key.is_empty() {
            return key;
        }
    }
    let path = std::env::var("RUSTDESK_KEY_FILE").unwrap_or_else(|_| "id_ed25519.pub".to_owned());
    std::fs::read_to_string(path)
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

pub async fn client_generator(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    Query(q): Query<ClientGeneratorQuery>,
) -> Result<Json<Value>, ApiError> {
    let _admin = auth::require_admin(&state.pool, &state.jwt_secret, &headers).await?;
    let base = super::oidc::request_base("", &headers);
    let authority = base
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or("")
        .split('/')
        .next()
        .unwrap_or("");
    let server = q
        .server
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| strip_web_port(authority).to_owned());
    let relay = q
        .relay
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| server.clone());
    let api = q
        .api
        .map(|s| s.trim().trim_end_matches('/').to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| base.clone());
    let site = super::schema::get_setting(&state.pool, "site_name")
        .await?
        .unwrap_or_default();
    let default_name = if site.trim().is_empty() {
        "RustDesk".to_owned()
    } else {
        site.chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
            .collect::<String>()
            .trim_matches('-')
            .chars()
            .take(32)
            .collect::<String>()
    };
    let name = q
        .name
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or(default_name);
    let name = if name.is_empty() { "RustDesk".to_owned() } else { name };
    if !valid_host(&server) {
        return Err(ApiError::bad_request("server must be a hostname or host:port"));
    }
    if !valid_host(&relay) {
        return Err(ApiError::bad_request("relay must be a hostname or host:port"));
    }
    if !valid_api_url(&api) {
        return Err(ApiError::bad_request("api must be an http:// or https:// URL"));
    }
    if !valid_client_name(&name) {
        return Err(ApiError::bad_request("name may only contain letters, digits, '.', '-' and '_' (max 32)"));
    }
    let key = read_relay_public_key();
    if !key.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_')) {
        return Err(ApiError::internal("Relay public key contains invalid characters"));
    }
    let safe_key = key.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '=' | '-' | '_'));
    let mut portable = format!("RustDesk-{name}-host={server},relay={relay}");
    if !key.is_empty() && safe_key {
        portable.push_str(&format!(",key={key}"));
    }
    portable.push_str(",.exe");

    let mut lines = vec![
        "#!/bin/sh".to_owned(),
        "set -eu".to_owned(),
        "if [ \"$(id -u)\" -ne 0 ]; then exec sudo \"$0\" \"$@\"; fi".to_owned(),
        "command -v rustdesk >/dev/null 2>&1 || { echo 'RustDesk CLI not found; install RustDesk first' >&2; exit 1; }".to_owned(),
        format!("rustdesk --option custom-rendezvous-server '{server}'"),
        format!("rustdesk --option relay-server '{relay}'"),
        format!("rustdesk --option api-server '{api}'"),
    ];
    if !key.is_empty() {
        lines.push(format!("rustdesk --option key '{key}'"));
    }
    lines.push("echo 'RustDesk custom server options applied.'".to_owned());
    let shell_script = lines.join("\n") + "\n";

    let ps1 = [
        "$ErrorActionPreference = 'Stop'".to_owned(),
        "$rd = (Get-Command rustdesk.exe -ErrorAction Stop).Source".to_owned(),
        format!("& $rd --option custom-rendezvous-server '{server}'"),
        format!("& $rd --option relay-server '{relay}'"),
        format!("& $rd --option api-server '{api}'"),
    ]
    .into_iter()
    .chain(if key.is_empty() {
        Vec::new()
    } else {
        vec![format!("& $rd --option key '{key}'")]
    })
    .collect::<Vec<_>>()
    .join("\r\n")
        + "\r\nWrite-Output 'RustDesk custom server options applied.'\r\n";

    let rename_note = if key.is_empty() {
        "将官方 Windows 便携版 rustdesk.exe 重命名为下方文件名后运行；如需 HTTPS API 或设置公钥，请以管理员身份运行 options 脚本。"
    } else if safe_key {
        "将官方 Windows 便携版 rustdesk.exe 重命名为下方文件名后运行即可预置服务器；如使用 HTTPS API，再以管理员身份运行 options 脚本。"
    } else {
        "公钥包含无法用于文件名的字符，已从便携版文件名中省略；请安装后以管理员身份运行 options 脚本设置公钥和 API。"
    };

    Ok(Json(json!({
        "name": name,
        "server": server,
        "relay": relay,
        "api": api,
        "key": key,
        "has_key": !key.is_empty(),
        "options": {
            "custom-rendezvous-server": server,
            "relay-server": relay,
            "api-server": api,
            "key": key,
        },
        "windows": {
            "portable_filename": portable,
            "rename_note": rename_note,
            "options_script": ps1,
        },
        "linux": {
            "filename": "rustdesk-custom-server.sh",
            "script": shell_script,
        },
        "macos": {
            "filename": "rustdesk-custom-server.command",
            "script": shell_script,
        },
        "note": "Linux/macOS 需要先安装官方 RustDesk 客户端；脚本通过 rustdesk --option 写入自托管服务器、中继、API 与公钥。"
    })))
}
