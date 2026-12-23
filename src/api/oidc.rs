use super::auth::{self, issue_token, TokenKind};
use super::schema;
use super::{parse_body, ApiError, ApiState};
use axum::body::Bytes;
use axum::extract::{Extension, Query};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::Json;
use hbb_common::log;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use std::time::Duration;

fn default_true() -> bool {
    true
}
fn default_scopes() -> String {
    "openid profile email".to_owned()
}

#[derive(Debug, Clone, Deserialize)]
pub struct OidcProvider {
    #[serde(default)]
    name: String,
    #[serde(default)]
    display_name: String,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    issuer: String,
    #[serde(default, alias = "authorizationEndpoint")]
    authorization_endpoint: String,
    #[serde(default, alias = "tokenEndpoint")]
    token_endpoint: String,
    #[serde(default, alias = "userinfoEndpoint")]
    userinfo_endpoint: String,
    #[serde(default, alias = "clientId")]
    client_id: String,
    #[serde(default, alias = "clientSecret")]
    client_secret: String,
    #[serde(default = "default_scopes", alias = "scope")]
    scopes: String,
    #[serde(default, alias = "redirectUri")]
    redirect_uri: String,
}

fn provider_name(p: &OidcProvider) -> &str {
    if p.name.trim().is_empty() { p.display_name.trim() } else { p.name.trim() }
}

async fn load_provider(state: &ApiState, name: &str) -> Result<OidcProvider, String> {
    let raw = schema::get_setting(&state.pool, "oidc_providers")
        .await
        .map_err(|e| format!("cannot read OIDC settings: {e}"))?
        .unwrap_or_default();
    let providers: Vec<OidcProvider> = serde_json::from_str(&raw).unwrap_or_default();
    let mut provider = providers
        .into_iter()
        .find(|p| p.enabled && (provider_name(p) == name || p.name == name))
        .ok_or_else(|| format!("OIDC provider not found: {name}"))?;
    if provider.issuer.trim().is_empty() {
        return Err("OIDC issuer is not configured".to_owned());
    }
    if (provider.authorization_endpoint.trim().is_empty() || provider.token_endpoint.trim().is_empty())
        && !provider.issuer.trim().is_empty()
    {
        let url = format!("{}/.well-known/openid-configuration", provider.issuer.trim_end_matches('/'));
        let resp = state
            .http
            .get(&url)
            .header("accept", "application/json")
            .send()
            .await
            .map_err(|e| format!("OIDC discovery request failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("OIDC discovery failed: HTTP {}", resp.status().as_u16()));
        }
        let doc: Value = resp.json().await.map_err(|e| format!("OIDC discovery parse error: {e}"))?;
        if provider.authorization_endpoint.trim().is_empty() {
            provider.authorization_endpoint = doc["authorization_endpoint"].as_str().unwrap_or("").to_owned();
        }
        if provider.token_endpoint.trim().is_empty() {
            provider.token_endpoint = doc["token_endpoint"].as_str().unwrap_or("").to_owned();
        }
        if provider.userinfo_endpoint.trim().is_empty() {
            provider.userinfo_endpoint = doc["userinfo_endpoint"].as_str().unwrap_or("").to_owned();
        }
    }
    if provider.client_id.trim().is_empty() {
        return Err("OIDC client_id is not configured".to_owned());
    }
    if provider.authorization_endpoint.trim().is_empty() || provider.token_endpoint.trim().is_empty() {
        return Err("OIDC endpoints are not configured".to_owned());
    }
    Ok(provider)
}

#[derive(Deserialize, Default)]
struct AuthStart {
    #[serde(default)]
    op: String,
    #[serde(default)]
    id: String,
    #[serde(default)]
    uuid: String,
    #[serde(default, alias = "api_domain")]
    apiDomain: String,
}

fn random_token() -> String {
    format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple())
}

pub(super) fn request_base(api_domain: &str, headers: &HeaderMap) -> String {
    let domain = api_domain.trim().trim_end_matches('/');
    if !domain.is_empty() {
        return domain.to_owned();
    }
    let host = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get(header::HOST))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("127.0.0.1:21114");
    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .filter(|p| *p == "http" || *p == "https")
        .unwrap_or("http");
    let prefix = headers
        .get("x-forwarded-prefix")
        .and_then(|v| v.to_str().ok())
        .map(|p| p.trim().trim_end_matches('/'))
        .filter(|p| {
            p.len() <= 128
                && p.starts_with('/')
                && !p.contains("..")
                && p.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.'))
        })
        .unwrap_or("");
    format!("{proto}://{host}{prefix}")
}

pub async fn auth_start(
    Extension(state): Extension<ApiState>,
    headers: HeaderMap,
    body: Bytes,
) -> Json<Value> {
    match auth_start_inner(&state, &headers, &body).await {
        Ok(v) => Json(v),
        Err(err) => Json(json!({ "error": err.message })),
    }
}

async fn auth_start_inner(
    state: &ApiState,
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<Value, ApiError> {
    let req: AuthStart = parse_body(body)?;
    let name = req.op.strip_prefix("oidc/").unwrap_or(req.op.as_str());
    if name.trim().is_empty() {
        return Ok(json!({ "error": "OIDC provider is required" }));
    }
    let provider = match load_provider(state, name).await {
        Ok(p) => p,
        Err(err) => return Ok(json!({ "error": err })),
    };
    let base = request_base(&req.apiDomain, headers);
    let redirect_uri = if provider.redirect_uri.trim().is_empty() {
        format!("{base}/api/oidc/callback")
    } else {
        provider.redirect_uri.trim().to_owned()
    };
    if !redirect_uri.starts_with("http://") && !redirect_uri.starts_with("https://") {
        return Ok(json!({ "error": "Invalid OIDC redirect URI" }));
    }
    let auth_url = match url::Url::parse(provider.authorization_endpoint.trim()) {
        Ok(u) if u.scheme() == "https" || u.scheme() == "http" => u,
        _ => return Ok(json!({ "error": "Invalid OIDC authorization endpoint" })),
    };
    let state_token = random_token();
    let code = uuid::Uuid::new_v4().simple().to_string();
    let nonce = random_token();
    let mut target = auth_url;
    target
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", provider.client_id.trim())
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("scope", provider.scopes.trim())
        .append_pair("state", &state_token)
        .append_pair("nonce", &nonce);
    let now = chrono::Utc::now().timestamp();
    let _ = sqlx::query("DELETE FROM oidc_states WHERE created_at < ?")
        .bind(now - 86400)
        .execute(&state.pool)
        .await;
    sqlx::query("INSERT OR REPLACE INTO oidc_states (state, provider, device_id, device_uuid, redirect_uri, completed_body, created_at, code, nonce, code_verifier) VALUES (?, ?, ?, ?, ?, NULL, ?, ?, ?, '')")
        .bind(&state_token)
        .bind(provider_name(&provider))
        .bind(req.id.trim())
        .bind(req.uuid.trim())
        .bind(&redirect_uri)
        .bind(now)
        .bind(&code)
        .bind(&nonce)
        .execute(&state.pool)
        .await?;
    Ok(json!({ "code": code, "url": target.to_string() }))
}

#[derive(Deserialize, Default)]
pub struct AuthQuery {
    #[serde(default)]
    code: String,
    #[serde(default)]
    id: String,
    #[serde(default)]
    uuid: String,
}

fn inner_error(message: &str) -> Json<Value> {
    Json(json!({ "body": json!({ "error": message }).to_string() }))
}

pub async fn auth_query(
    Extension(state): Extension<ApiState>,
    Query(q): Query<AuthQuery>,
) -> Json<Value> {
    if q.code.trim().is_empty() {
        return inner_error("No authed oidc is found");
    }
    let row = match sqlx::query("SELECT state, device_id, device_uuid, completed_body, created_at FROM oidc_states WHERE code = ?")
        .bind(q.code.trim())
        .fetch_optional(&state.pool)
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => return inner_error("No authed oidc is found"),
        Err(err) => {
            log::error!("OIDC query error: {err}");
            return inner_error("OIDC login failed");
        }
    };
    let completed: Option<String> = row.try_get("completed_body").ok().flatten();
    if completed.is_none() {
        return inner_error("No authed oidc is found");
    }
    let stored_id: String = row.try_get("device_id").unwrap_or_default();
    let stored_uuid: String = row.try_get("device_uuid").unwrap_or_default();
    if (!stored_uuid.is_empty() && !q.uuid.is_empty() && stored_uuid != q.uuid.trim())
        || (!stored_id.is_empty() && !q.id.is_empty() && stored_id != q.id.trim())
    {
        return inner_error("No authed oidc is found");
    }
    if let Some(body) = completed {
        let _ = sqlx::query("DELETE FROM oidc_states WHERE code = ?")
            .bind(q.code.trim())
            .execute(&state.pool)
            .await;
        return Json(json!({ "body": body }));
    }
    inner_error("No authed oidc is found")
}

#[derive(Deserialize, Default)]
pub struct CallbackQuery {
    #[serde(default)]
    code: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    error: String,
    #[serde(default)]
    error_description: String,
}

fn html_page(status: StatusCode, title: &str, message: &str) -> Response {
    let escape = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    };
    let html = format!(
        "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{}</title><style>body{{font-family:system-ui,sans-serif;background:#f5f7fb;color:#1f2937;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0}}main{{background:#fff;padding:32px 40px;border-radius:12px;box-shadow:0 4px 24px rgba(0,0,0,.08);max-width:480px;text-align:center}}h1{{font-size:20px;margin:0 0 12px}}p{{margin:0;color:#4b5563;line-height:1.6}}</style></head><body><main><h1>{}</h1><p>{}</p></main></body></html>",
        escape(title),
        escape(title),
        escape(message)
    );
    (status, Html(html)).into_response()
}

pub async fn callback(
    Extension(state): Extension<ApiState>,
    Query(q): Query<CallbackQuery>,
) -> Response {
    match callback_inner(&state, q).await {
        Ok(()) => html_page(StatusCode::OK, "登录成功", "身份验证已完成，请返回 RustDesk 客户端。"),
        Err(err) => html_page(StatusCode::BAD_REQUEST, "登录失败", &err),
    }
}

fn trim_trailing_slash(s: &str) -> &str {
    s.trim_end_matches('/')
}

fn base64_url_decode(input: &str) -> Option<Vec<u8>> {
    base64::decode_config(input, base64::URL_SAFE_NO_PAD)
        .or_else(|_| base64::decode_config(input, base64::URL_SAFE))
        .ok()
}

fn jwt_payload(token: &str) -> Result<Value, String> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() < 2 {
        return Err("Invalid ID token".to_owned());
    }
    let bytes = base64_url_decode(parts[1]).ok_or_else(|| "Invalid ID token encoding".to_owned())?;
    serde_json::from_slice::<Value>(&bytes).map_err(|_| "Invalid ID token payload".to_owned())
}

async fn fetch_jwks_validate(state: &ApiState, provider: &OidcProvider, token: &str) -> Result<(), String> {
    let issuer = trim_trailing_slash(provider.issuer.trim());
    if issuer.is_empty() {
        return Err("OIDC issuer is not configured".to_owned());
    }
    let doc_resp = state
        .http
        .get(format!("{issuer}/.well-known/openid-configuration"))
        .header("accept", "application/json")
        .timeout(Duration::from_secs(15))
        .send()
        .await
        .map_err(|e| format!("OIDC discovery request failed: {e}"))?;
    if !doc_resp.status().is_success() {
        return Err(format!("OIDC discovery failed: HTTP {}", doc_resp.status().as_u16()));
    }
    let doc: Value = doc_resp
        .json()
        .await
        .map_err(|e| format!("OIDC discovery parse error: {e}"))?;
    let jwks_uri = doc["jwks_uri"].as_str().unwrap_or("").trim();
    if jwks_uri.is_empty() {
        return Err("OIDC provider does not expose a JWKS URI".to_owned());
    }
    let header_part = token.split('.').next().unwrap_or("");
    let header: Value = base64_url_decode(header_part)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(Value::Null);
    if header["alg"].as_str() != Some("RS256") {
        return Err("OIDC ID token must be signed with RS256".to_owned());
    }
    let kid = header["kid"].as_str().unwrap_or("");
    let jwks_resp = state
        .http
        .get(jwks_uri)
        .header("accept", "application/json")
        .timeout(Duration::from_secs(15))
        .send()
        .await
        .map_err(|e| format!("OIDC JWKS request failed: {e}"))?;
    if !jwks_resp.status().is_success() {
        return Err(format!("OIDC JWKS failed: HTTP {}", jwks_resp.status().as_u16()));
    }
    let jwks: Value = jwks_resp
        .json()
        .await
        .map_err(|e| format!("OIDC JWKS parse error: {e}"))?;
    let keys = jwks["keys"].as_array().cloned().unwrap_or_default();
    for key in keys {
        if !kid.is_empty() && key["kid"].as_str().unwrap_or("") != kid {
            continue;
        }
        if key["kty"].as_str() != Some("RSA") {
            continue;
        }
        if let Some(use_) = key["use"].as_str() {
            if use_ != "sig" {
                continue;
            }
        }
        if let Some(alg) = key["alg"].as_str() {
            if alg != "RS256" {
                continue;
            }
        }
        let (Some(n), Some(e)) = (key["n"].as_str(), key["e"].as_str()) else { continue };
        let (n, e) = match (base64_url_decode(n), base64_url_decode(e)) {
            (Some(n), Some(e)) => (n, e),
            _ => continue,
        };
        let decoding_key = jsonwebtoken::DecodingKey::from_rsa_raw_components(&n, &e);
        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
        validation.validate_exp = true;
        validation.leeway = 60;
        if !provider.client_id.trim().is_empty() {
            validation.set_audience(&[provider.client_id.trim()]);
        }
        validation.set_issuer(&[issuer]);
        if jsonwebtoken::decode::<Value>(token, &decoding_key, &validation).is_ok() {
            return Ok(());
        }
    }
    Err("OIDC ID token signature verification failed".to_owned())
}

async fn callback_inner(state: &ApiState, q: CallbackQuery) -> Result<(), String> {
    if !q.error.trim().is_empty() {
        let msg = if q.error_description.trim().is_empty() { q.error.trim() } else { q.error_description.trim() };
        return Err(format!("Identity provider rejected the login: {msg}"));
    }
    let code = q.code.trim();
    let state_token = q.state.trim();
    if code.is_empty() || state_token.is_empty() {
        return Err("Missing authorization code or state".to_owned());
    }
    let row = sqlx::query("SELECT provider, device_id, device_uuid, redirect_uri, created_at, nonce FROM oidc_states WHERE state = ?")
        .bind(state_token)
        .fetch_optional(&state.pool)
        .await
        .map_err(|e| format!("OIDC state lookup failed: {e}"))?
        .ok_or_else(|| "Unknown or already-used OIDC state".to_owned())?;
    let created_at: i64 = row.try_get("created_at").unwrap_or(0);
    if chrono::Utc::now().timestamp() - created_at > 900 {
        let _ = sqlx::query("DELETE FROM oidc_states WHERE state = ?").bind(state_token).execute(&state.pool).await;
        return Err("OIDC login request has expired".to_owned());
    }
    let provider_name_row: String = row.try_get("provider").unwrap_or_default();
    let device_id: String = row.try_get("device_id").unwrap_or_default();
    let _device_uuid: String = row.try_get("device_uuid").unwrap_or_default();
    let redirect_uri: String = row.try_get("redirect_uri").unwrap_or_default();
    let nonce: String = row.try_get("nonce").unwrap_or_default();
    let provider = load_provider(state, &provider_name_row).await?;
    let mut form: Vec<(&str, String)> = vec![
        ("grant_type", "authorization_code".to_owned()),
        ("code", code.to_owned()),
        ("redirect_uri", redirect_uri.clone()),
        ("client_id", provider.client_id.trim().to_owned()),
    ];
    if !provider.client_secret.trim().is_empty() {
        form.push(("client_secret", provider.client_secret.trim().to_owned()));
    }
    let resp = state
        .http
        .post(provider.token_endpoint.trim())
        .timeout(Duration::from_secs(15))
        .header("accept", "application/json")
        .form(&form)
        .send()
        .await
        .map_err(|e| format!("OIDC token request failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("OIDC token exchange failed: HTTP {}", resp.status().as_u16()));
    }
    let token_body: Value = resp.json().await.map_err(|e| format!("OIDC token response error: {e}"))?;
    if let Some(err) = token_body["error"].as_str() {
        let desc = token_body["error_description"].as_str().unwrap_or("");
        return Err(format!("OIDC token exchange error: {err} {desc}"));
    }
    let access_token = token_body["access_token"].as_str().unwrap_or("").to_owned();
    let id_token = token_body["id_token"].as_str().unwrap_or("").to_owned();
    if id_token.is_empty() {
        return Err("OIDC token response did not include an ID token".to_owned());
    }
    let payload = jwt_payload(&id_token)?;
    let exp = payload["exp"]
        .as_i64()
        .ok_or_else(|| "OIDC ID token is missing exp".to_owned())?;
    if exp < chrono::Utc::now().timestamp() - 60 {
        return Err("ID token has expired".to_owned());
    }
    let expected = trim_trailing_slash(provider.issuer.trim());
    let actual_issuer = payload["iss"]
        .as_str()
        .ok_or_else(|| "OIDC ID token is missing iss".to_owned())?;
    if trim_trailing_slash(actual_issuer) != expected {
        return Err("ID token issuer mismatch".to_owned());
    }
    if !nonce.is_empty() {
        let actual_nonce = payload["nonce"]
            .as_str()
            .ok_or_else(|| "OIDC ID token is missing nonce".to_owned())?;
        if !auth::constant_time_eq(actual_nonce.as_bytes(), nonce.as_bytes()) {
            return Err("ID token nonce mismatch".to_owned());
        }
    }
    if !provider.client_id.trim().is_empty() {
        let aud_ok = match &payload["aud"] {
            Value::String(s) => s == provider.client_id.trim(),
            Value::Array(a) => a.iter().any(|v| v.as_str() == Some(provider.client_id.trim())),
            _ => false,
        };
        if !aud_ok {
            return Err("ID token audience mismatch".to_owned());
        }
    }
    fetch_jwks_validate(state, &provider, &id_token).await?;
    let id_sub = payload["sub"].as_str().unwrap_or("").trim().to_owned();
    if id_sub.is_empty() {
        return Err("OIDC provider did not return a subject".to_owned());
    }
    let mut claims = payload;
    if !provider.userinfo_endpoint.trim().is_empty() && !access_token.is_empty() {
        let resp = state
            .http
            .get(provider.userinfo_endpoint.trim())
            .bearer_auth(&access_token)
            .header("accept", "application/json")
            .timeout(Duration::from_secs(15))
            .send()
            .await;
        match resp {
            Ok(r) if r.status().is_success() => {
                if let Ok(info) = r.json::<Value>().await {
                    if let Some(info_sub) = info["sub"].as_str() {
                        if info_sub.trim() != id_sub {
                            return Err("OIDC userinfo subject mismatch".to_owned());
                        }
                    }
                    if let (Some(target), Some(src)) = (claims.as_object_mut(), info.as_object()) {
                        for (k, v) in src {
                            target.insert(k.clone(), v.clone());
                        }
                    } else {
                        claims = info;
                    }
                }
            }
            Ok(r) => return Err(format!("OIDC userinfo failed: HTTP {}", r.status().as_u16())),
            Err(e) => return Err(format!("OIDC userinfo request failed: {e}")),
        }
    }
    let sub = id_sub;
    let subject = format!("{}:{}", provider_name(&provider), sub);
    let email = claims["email"].as_str().unwrap_or("").trim().to_owned();
    let email_verified = claims["email_verified"].as_bool().unwrap_or(false);
    let preferred = claims["preferred_username"]
        .as_str()
        .or_else(|| claims["name"].as_str())
        .or_else(|| claims["display_name"].as_str())
        .unwrap_or("")
        .trim()
        .to_owned();
    let display_name = claims["name"]
        .as_str()
        .or_else(|| claims["display_name"].as_str())
        .unwrap_or(preferred.as_str())
        .trim()
        .to_owned();
    let user = ensure_user(
        state,
        &subject,
        &preferred,
        &email,
        email_verified,
        &display_name,
    )
    .await?;
    let payload = user.payload();
    let body = if user.totp_enabled != 0 {
        let secret = issue_token(&state.jwt_secret, user.id, &user.name, TokenKind::Tfa, 300)
            .map_err(|e| e.message)?;
        json!({
            "access_token": "",
            "type": "email_check",
            "tfa_type": "tfa_check",
            "secret": secret,
            "user": payload,
        })
    } else {
        let access = issue_token(&state.jwt_secret, user.id, &user.name, TokenKind::Access, 30 * 24 * 3600)
            .map_err(|e| e.message)?;
        json!({
            "access_token": access,
            "type": "access_token",
            "tfa_type": "",
            "secret": "",
            "user": payload,
        })
    };
    let body_str = body.to_string();
    let result = sqlx::query("UPDATE oidc_states SET completed_body = ? WHERE state = ? AND completed_body IS NULL")
        .bind(&body_str)
        .bind(state_token)
        .execute(&state.pool)
        .await
        .map_err(|e| format!("OIDC completion store failed: {e}"))?;
    if result.rows_affected() != 1 {
        return Err("OIDC login request was already completed".to_owned());
    }
    let _ = device_id;
    Ok(())
}

async fn ensure_user(
    state: &ApiState,
    subject: &str,
    preferred: &str,
    email: &str,
    email_verified: bool,
    display_name: &str,
) -> Result<auth::User, String> {
    if let Some(u) = sqlx::query_as::<_, auth::User>("SELECT * FROM users WHERE oidc_subject = ?")
        .bind(subject)
        .fetch_optional(&state.pool)
        .await
        .map_err(|e| e.to_string())?
    {
        if u.status != 1 {
            return Err("User account is disabled".to_owned());
        }
        return Ok(u);
    }
    let mut existing = None;
    if email_verified && !email.is_empty() {
        existing = sqlx::query_as::<_, auth::User>(
            "SELECT * FROM users WHERE email != '' AND email = ? COLLATE NOCASE AND oidc_subject IS NULL AND ldap_dn IS NULL",
        )
        .bind(email)
        .fetch_optional(&state.pool)
        .await
        .map_err(|e| e.to_string())?;
    }
    if let Some(u) = existing {
        sqlx::query("UPDATE users SET oidc_subject = ?, updated_at = ? WHERE id = ?")
            .bind(subject)
            .bind(chrono::Utc::now().timestamp())
            .bind(u.id)
            .execute(&state.pool)
            .await
            .map_err(|e| e.to_string())?;
        let refreshed = sqlx::query_as::<_, auth::User>("SELECT * FROM users WHERE id = ?")
            .bind(u.id)
            .fetch_one(&state.pool)
            .await
            .map_err(|e| e.to_string())?;
        if refreshed.status != 1 {
            return Err("User account is disabled".to_owned());
        }
        return Ok(refreshed);
    }
    let raw = if !preferred.is_empty() { preferred } else { email.split('@').next().unwrap_or("") };
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'))
        .take(54)
        .collect();
    let base = if cleaned.is_empty() { "oidc_user".to_owned() } else { cleaned };
    let mut name = base.clone();
    let mut suffix = 1u32;
    while auth::find_user_by_name(&state.pool, &name).await.map_err(|e| e.to_string())?.is_some() {
        suffix += 1;
        name = format!("{base}_{suffix}");
    }
    let hash = auth::hash_password(uuid::Uuid::new_v4().simple().to_string())
        .await
        .map_err(|e| e.to_string())?;
    let now = chrono::Utc::now().timestamp();
    sqlx::query("INSERT INTO users (name, display_name, email, password_hash, status, is_admin, oidc_subject, created_at, updated_at) VALUES (?, ?, ?, ?, 1, 0, ?, ?, ?)")
        .bind(&name)
        .bind(if display_name.is_empty() { &name } else { display_name })
        .bind(email)
        .bind(&hash)
        .bind(subject)
        .bind(now)
        .bind(now)
        .execute(&state.pool)
        .await
        .map_err(|e| e.to_string())?;
    let row = sqlx::query("SELECT id FROM users WHERE name = ?")
        .bind(&name)
        .fetch_one(&state.pool)
        .await
        .map_err(|e| e.to_string())?;
    let id: i64 = row.try_get("id").map_err(|e| e.to_string())?;
    super::client::ensure_personal_ab(&state.pool, id)
        .await
        .map_err(|e| e.to_string())?;
    let user = auth::find_user(&state.pool, id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Failed to create OIDC user".to_owned())?;
    Ok(user)
}

#[cfg(test)]
mod tests {
    use super::request_base;
    use axum::http::{HeaderMap, HeaderValue};

    #[test]
    fn request_base_appends_safe_proxy_prefix() {
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("goalson.top"));
        headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        headers.insert("x-forwarded-prefix", HeaderValue::from_static("/rd/"));
        assert_eq!(request_base("", &headers), "https://goalson.top/rd");

        headers.insert("x-forwarded-prefix", HeaderValue::from_static("/bad/../path"));
        assert_eq!(request_base("", &headers), "https://goalson.top");
    }
}
