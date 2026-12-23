pub mod admin;
pub mod auth;
pub mod client;
pub mod ldap;
pub mod oidc;
pub mod schema;
pub mod web;

use axum::{
    body::Bytes,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{any, get, post, put},
    Extension, Json, Router,
};
use hbb_common::tokio;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tower_http::cors::CorsLayer;

#[derive(Clone)]
pub struct ApiState {
    pub pool: SqlitePool,
    pub jwt_secret: Arc<Vec<u8>>,
    pub http: reqwest::Client,
    pub login_fails: Arc<tokio::sync::Mutex<HashMap<String, (u32, Instant)>>>,
}

impl ApiState {
    pub fn new(pool: SqlitePool, jwt_secret: Arc<Vec<u8>>) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .user_agent("RustDesk-Console/1.0")
            .build()
            .map_err(|e| format!("http client error: {e}"))?;
        Ok(Self {
            pool,
            jwt_secret,
            http,
            login_fails: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        })
    }
}

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
}

impl ApiError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self { status, message: message.into() }
    }
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, message)
    }
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, message)
    }
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, message)
    }
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, message)
    }
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, message)
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(err: sqlx::Error) -> Self {
        hbb_common::log::error!("API database error: {err}");
        Self::internal("Database error")
    }
}

impl From<serde_json::Error> for ApiError {
    fn from(_: serde_json::Error) -> Self {
        Self::bad_request("Invalid JSON body")
    }
}

pub fn parse_body<T: DeserializeOwned>(body: &Bytes) -> Result<T, ApiError> {
    if body.is_empty() {
        return Err(ApiError::bad_request("Request body is required"));
    }
    serde_json::from_slice(body).map_err(|_| ApiError::bad_request("Invalid JSON body"))
}

pub fn parse_optional_body<T: DeserializeOwned + Default>(body: &Bytes) -> Result<T, ApiError> {
    if body.is_empty() {
        return Ok(T::default());
    }
    serde_json::from_slice(body).map_err(|_| ApiError::bad_request("Invalid JSON body"))
}

pub fn ok_json() -> Json<Value> {
    Json(json!({}))
}

pub fn router(state: ApiState) -> Router {
    Router::new()
        .route("/api/login", post(client::login))
        .route("/api/login-options", get(client::login_options))
        .route("/api/logout", post(client::logout))
        .route("/api/currentUser", post(client::current_user))
        .route("/api/heartbeat", post(client::heartbeat))
        .route("/api/sysinfo", post(client::sysinfo))
        .route("/api/sysinfo_ver", post(client::sysinfo_ver))
        .route("/api/ab/settings", post(client::ab_settings))
        .route("/api/ab/personal", post(client::ab_personal))
        .route("/api/ab", get(client::ab_list).post(client::ab_list))
        .route("/api/ab/shared/profiles", post(client::ab_shared_profiles))
        .route("/api/ab/peers", post(client::ab_peers))
        .route("/api/ab/tags/:guid", post(client::ab_tags))
        .route("/api/ab/peer/add/:guid", post(client::ab_peer_add))
        .route("/api/ab/peer/update/:guid", post(client::ab_peer_update).put(client::ab_peer_update))
        .route("/api/ab/peer/:guid", post(client::ab_peer_delete).delete(client::ab_peer_delete))
        .route("/api/ab/tag/add/:guid", post(client::ab_tag_add))
        .route("/api/ab/tag/rename/:guid", post(client::ab_tag_rename).put(client::ab_tag_rename))
        .route("/api/ab/tag/update/:guid", post(client::ab_tag_update).put(client::ab_tag_update))
        .route("/api/ab/tag/:guid", post(client::ab_tag_delete).delete(client::ab_tag_delete))
        .route("/api/users", get(client::users))
        .route("/api/peers", get(client::peers))
        .route("/api/device-group/accessible", get(client::accessible_groups))
        .route("/api/audit", post(client::audit_note).put(client::audit_note))
        .route("/api/audit/:typ", post(client::audit_upload).get(client::audit_guid_query))
        .route("/api/record", post(client::record_upload))
        .route("/api/switch-grant", post(client::switch_grant))
        .route("/api/oidc/auth", post(oidc::auth_start))
        .route("/api/oidc/auth-query", get(oidc::auth_query))
        .route("/api/oidc/callback", get(oidc::callback))
        .route("/api/devices/deploy", post(client::device_deploy))
        .route("/api/devices/cli", post(client::device_cli))
        .route("/api/admin/login", post(admin::login))
        .route("/api/admin/me", get(admin::me))
        .route("/api/admin/me/password", post(admin::change_own_password))
        .route("/api/admin/me/2fa/setup", post(admin::setup_2fa))
        .route("/api/admin/me/2fa/enable", post(admin::enable_2fa))
        .route("/api/admin/me/2fa/disable", post(admin::disable_2fa))
        .route("/api/admin/overview", get(admin::overview))
        .route("/api/admin/users", get(admin::list_users).post(admin::create_user))
        .route("/api/admin/users/:id", get(admin::get_user).put(admin::update_user).delete(admin::delete_user))
        .route("/api/admin/users/:id/password", post(admin::reset_password))
    .route("/api/admin/users/:id/2fa", post(admin::reset_2fa))
    .route("/api/admin/users/:id/2fa/setup", post(admin::setup_user_2fa))
    .route("/api/admin/users/:id/2fa/enable", post(admin::enable_user_2fa))
        .route("/api/admin/groups", get(admin::list_groups).post(admin::create_group))
        .route("/api/admin/groups/:id", put(admin::update_group).delete(admin::delete_group))
        .route("/api/admin/devices", get(admin::list_devices))
        .route("/api/admin/devices/:id", get(admin::get_device).put(admin::update_device).delete(admin::delete_device))
        .route("/api/admin/devices/:id/strategy", post(admin::set_device_strategy))
        .route("/api/admin/address-books", get(admin::list_address_books).post(admin::create_address_book))
        .route("/api/admin/address-books/:guid", get(admin::get_address_book).put(admin::update_address_book).delete(admin::delete_address_book))
        .route("/api/admin/address-books/:guid/shares", post(admin::share_address_book))
        .route("/api/admin/address-books/:guid/shares/remove", post(admin::unshare_address_book))
        .route("/api/admin/address-books/:guid/peers", post(admin::create_peer).delete(admin::delete_peer))
        .route("/api/admin/address-books/:guid/peers/:id", put(admin::update_peer))
        .route("/api/admin/audit", get(admin::list_audit))
        .route("/api/admin/settings", get(admin::get_settings).put(admin::update_settings))
        .route("/api/admin/relays", get(admin::list_relays).post(admin::create_relay))
        .route("/api/admin/relays/:id", put(admin::update_relay).delete(admin::delete_relay))
        .route("/api/admin/deploy-tokens", get(admin::list_deploy_tokens).post(admin::create_deploy_token))
    .route("/api/admin/deploy-tokens/:id/revoke", post(admin::revoke_deploy_token))
    .route("/api/admin/client-generator", get(admin::client_generator))
        .route("/", get(web::index))
        .route("/assets/console.js", get(web::js))
        .route("/assets/console.css", get(web::css))
        .route("/favicon.ico", get(web::favicon))
        .fallback(any(api_not_found))
        .layer(Extension(state))
        .layer(CorsLayer::permissive())
}

async fn api_not_found() -> ApiError {
    ApiError::not_found("Not found")
}

pub fn spawn_from_args() -> hbb_common::ResultType<()> {
    let port = crate::common::get_arg_or("api-port", "21114".to_owned());
    let port: u16 = port
        .parse()
        .map_err(|_| hbb_common::anyhow::anyhow!("Invalid API port: {port}"))?;
    let bind = crate::common::get_arg_or("api-bind", "0.0.0.0".to_owned());
    let bind: IpAddr = bind
        .parse()
        .map_err(|_| hbb_common::anyhow::anyhow!("Invalid API bind address: {bind}"))?;
    let db = crate::common::get_arg_or("api-db", "api_v1.sqlite3".to_owned());
    tokio::spawn(async move {
        if let Err(err) = serve(bind, port, db).await {
            hbb_common::log::error!("API server failed: {err}");
            std::process::exit(1);
        }
    });
    Ok(())
}

pub async fn serve(bind: IpAddr, port: u16, db: String) -> Result<(), String> {
    let (pool, init) = schema::init_db(&db).await?;
    let state = ApiState::new(pool, init.jwt_secret)?;
    if let Err(err) = admin::apply_relays_to_runtime(&state.pool).await {
        hbb_common::log::warn!("Failed to load distributed relays: {err}");
    }
    if let Some(password) = init.generated_admin_password {
        hbb_common::log::warn!("API admin user created: admin / {password} (change this password after first login)");
    }
    let app = router(state);
    let addr = SocketAddr::new(bind, port);
    let listener = std::net::TcpListener::bind(addr).map_err(|e| format!("API bind {addr}: {e}"))?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    hbb_common::log::info!("API server listening on http://{addr}");
    axum::Server::from_tcp(listener)
        .map_err(|e| format!("API server: {e}"))?
        .serve(app.into_make_service())
        .await
        .map_err(|e| format!("API server: {e}"))
}
