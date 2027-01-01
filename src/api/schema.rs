use hbb_common::log;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Row, SqlitePool};
use std::{str::FromStr, sync::Arc, time::Duration};

const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL DEFAULT '', modified_at INTEGER NOT NULL DEFAULT 0)",
    "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, display_name TEXT NOT NULL DEFAULT '', email TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '', avatar TEXT NOT NULL DEFAULT '', password_hash TEXT NOT NULL DEFAULT '', verifier TEXT NOT NULL DEFAULT '', status INTEGER NOT NULL DEFAULT 1, is_admin INTEGER NOT NULL DEFAULT 0, totp_secret TEXT, totp_pending TEXT, totp_enabled INTEGER NOT NULL DEFAULT 0, oidc_subject TEXT, ldap_dn TEXT, token_valid_after INTEGER NOT NULL DEFAULT 0, token_version INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0)",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_oidc ON users(oidc_subject) WHERE oidc_subject IS NOT NULL",
    "CREATE TABLE IF NOT EXISTS groups (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, note TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL DEFAULT 0)",
    "CREATE TABLE IF NOT EXISTS group_members (group_id INTEGER NOT NULL, user_id INTEGER NOT NULL, PRIMARY KEY (group_id, user_id))",
    "CREATE TABLE IF NOT EXISTS devices (id TEXT PRIMARY KEY, uuid TEXT NOT NULL DEFAULT '', pk TEXT NOT NULL DEFAULT '', name TEXT NOT NULL DEFAULT '', hostname TEXT NOT NULL DEFAULT '', os TEXT NOT NULL DEFAULT '', platform TEXT NOT NULL DEFAULT '', username TEXT NOT NULL DEFAULT '', version TEXT NOT NULL DEFAULT '', user_id INTEGER, group_id INTEGER, note TEXT NOT NULL DEFAULT '', online INTEGER NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0, last_seen INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0, ip TEXT NOT NULL DEFAULT '', info_json TEXT NOT NULL DEFAULT '{}', sysinfo_ver TEXT NOT NULL DEFAULT '', sysinfo_text TEXT, strategy_json TEXT, strategy_ver INTEGER NOT NULL DEFAULT 0, strategy_updated_at INTEGER NOT NULL DEFAULT 0)",
    "CREATE INDEX IF NOT EXISTS idx_devices_user ON devices(user_id)",
    "CREATE TABLE IF NOT EXISTS address_books (guid TEXT PRIMARY KEY, name TEXT NOT NULL, owner TEXT NOT NULL DEFAULT '', owner_user_id INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '', rule INTEGER NOT NULL DEFAULT 3, shared INTEGER NOT NULL DEFAULT 0, personal INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0)",
    "CREATE TABLE IF NOT EXISTS ab_shares (ab_guid TEXT NOT NULL, subject_type TEXT NOT NULL, subject_id INTEGER NOT NULL, rule INTEGER NOT NULL DEFAULT 1, PRIMARY KEY (ab_guid, subject_type, subject_id))",
    "CREATE TABLE IF NOT EXISTS peers (ab_guid TEXT NOT NULL, id TEXT NOT NULL, alias TEXT NOT NULL DEFAULT '', hash TEXT NOT NULL DEFAULT '', password TEXT NOT NULL DEFAULT '', username TEXT NOT NULL DEFAULT '', hostname TEXT NOT NULL DEFAULT '', platform TEXT NOT NULL DEFAULT '', tags_json TEXT NOT NULL DEFAULT '[]', note TEXT NOT NULL DEFAULT '', force_always_relay INTEGER NOT NULL DEFAULT 0, rdp_port INTEGER NOT NULL DEFAULT 0, rdp_username TEXT NOT NULL DEFAULT '', login_name TEXT NOT NULL DEFAULT '', updated_at INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (ab_guid, id))",
    "CREATE TABLE IF NOT EXISTS tags (ab_guid TEXT NOT NULL, name TEXT NOT NULL, color INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (ab_guid, name))",
    "CREATE TABLE IF NOT EXISTS audit_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, guid TEXT NOT NULL DEFAULT '', typ TEXT NOT NULL DEFAULT '', action TEXT NOT NULL DEFAULT '', user_id INTEGER, device_id TEXT, peer_id TEXT, ip TEXT NOT NULL DEFAULT '', data_json TEXT NOT NULL DEFAULT '{}', note TEXT NOT NULL DEFAULT '', nonce TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL DEFAULT 0)",
    "CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at)",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_nonce ON audit_logs(nonce) WHERE nonce != ''",
    "CREATE INDEX IF NOT EXISTS idx_audit_guid ON audit_logs(guid)",
    "CREATE TABLE IF NOT EXISTS relays (id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT NOT NULL, port INTEGER NOT NULL DEFAULT 21117, region TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL DEFAULT 0)",
    "CREATE TABLE IF NOT EXISTS deploy_tokens (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL DEFAULT '', token_hash TEXT NOT NULL UNIQUE, created_by INTEGER, expires_at INTEGER NOT NULL DEFAULT 0, revoked INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL DEFAULT 0)",
    "CREATE TABLE IF NOT EXISTS oidc_states (state TEXT PRIMARY KEY, provider TEXT NOT NULL, device_id TEXT NOT NULL DEFAULT '', device_uuid TEXT NOT NULL DEFAULT '', redirect_uri TEXT NOT NULL DEFAULT '', completed_body TEXT, created_at INTEGER NOT NULL DEFAULT 0, code TEXT NOT NULL DEFAULT '', nonce TEXT NOT NULL DEFAULT '', code_verifier TEXT NOT NULL DEFAULT '')",
    "CREATE INDEX IF NOT EXISTS idx_oidc_states_code ON oidc_states(code)",
    "CREATE TABLE IF NOT EXISTS totp_recovery (user_id INTEGER NOT NULL, code_hash TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (user_id, code_hash))",
        "CREATE TABLE IF NOT EXISTS switch_grants (id TEXT NOT NULL, verifier_hash TEXT NOT NULL, created_at INTEGER NOT NULL DEFAULT 0, expires_at INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (id, verifier_hash))",
    "CREATE TABLE IF NOT EXISTS revoked_tokens (jti TEXT PRIMARY KEY, expires_at INTEGER NOT NULL DEFAULT 0)",
];

pub struct DbInit {
    pub jwt_secret: Arc<Vec<u8>>,
    pub generated_admin_password: Option<String>,
}

pub async fn init_db(path: &str) -> Result<(SqlitePool, DbInit), String> {
    let opts = SqliteConnectOptions::from_str(&format!("sqlite://{path}"))
        .map_err(|e| format!("invalid database path: {e}"))?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .busy_timeout(Duration::from_secs(10))
        .foreign_keys(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(8)
        .connect_with(opts)
        .await
        .map_err(|e| format!("cannot open API database: {e}"))?;
    for sql in SCHEMA {
        sqlx::query(sql).execute(&pool).await.map_err(|e| format!("schema error: {e}"))?;
    }
    // Additive migrations for databases created by earlier builds.
    for sql in [
        "ALTER TABLE oidc_states ADD COLUMN code TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE oidc_states ADD COLUMN nonce TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE oidc_states ADD COLUMN code_verifier TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE users ADD COLUMN token_valid_after INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 0",
    ] {
        if let Err(err) = sqlx::query(sql).execute(&pool).await {
            let msg = err.to_string();
            if !msg.contains("duplicate column name") {
                log::warn!("API schema migration skipped: {msg}");
            }
        }
    }
    let now = chrono::Utc::now().timestamp();
    let secret = match sqlx::query("SELECT value FROM settings WHERE key = 'jwt_secret'")
        .fetch_optional(&pool)
        .await
        .map_err(|e| e.to_string())?
    {
        Some(row) => row.try_get::<String, _>("value").map_err(|e| e.to_string())?,
        None => {
            let s = format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
            sqlx::query("INSERT INTO settings (key, value, modified_at) VALUES ('jwt_secret', ?, ?) ")
                .bind(&s)
                .bind(now)
                .execute(&pool)
                .await
                .map_err(|e| e.to_string())?;
            s
        }
    };
    let user_count: i64 = sqlx::query("SELECT COUNT(*) AS c FROM users")
        .fetch_one(&pool)
        .await
        .map_err(|e| e.to_string())?
        .try_get("c")
        .map_err(|e| e.to_string())?;
    let mut generated = None;
    if user_count == 0 {
        let password = std::env::var("RUSTDESK_ADMIN_PASSWORD")
            .ok()
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| {
                let p = format!("{}", uuid::Uuid::new_v4().simple());
                generated = Some(p.clone());
                p
            });
        let hash = hbb_common::tokio::task::spawn_blocking(move || bcrypt::hash(password, 10))
            .await
            .map_err(|e| format!("password task failed: {e}"))?
            .map_err(|e| format!("password hash failed: {e}"))?;
        sqlx::query("INSERT INTO users (name, display_name, password_hash, status, is_admin, verifier, email, created_at, updated_at) VALUES ('admin', 'Administrator', ?, 1, 1, '', '', ?, ?)")
            .bind(hash)
            .bind(now)
            .bind(now)
            .execute(&pool)
            .await
            .map_err(|e| e.to_string())?;
        let ab_guid = format!("{}", uuid::Uuid::new_v4());
        sqlx::query("INSERT INTO address_books (guid, name, owner, owner_user_id, rule, shared, personal, created_at, updated_at) VALUES (?, 'My address book', 'admin', 1, 3, 0, 1, ?, ?)")
            .bind(&ab_guid)
            .bind(now)
            .bind(now)
            .execute(&pool)
            .await
            .map_err(|e| e.to_string())?;
    }
    let defaults = [
        ("max_peer_one_ab", "1000"),
        ("site_name", "RustDesk Console"),
        ("allow_registration", "false"),
        ("strategy_json", "{\"config_options\":{},\"extra\":{}}"),
        ("oidc_providers", "[]"),
        ("ldap_config", "{}"),
        ("relay_servers", "[]"),
    ];
    for (k, v) in defaults {
        sqlx::query("INSERT OR IGNORE INTO settings (key, value, modified_at) VALUES (?, ?, ?)")
            .bind(k)
            .bind(v)
            .bind(now)
            .execute(&pool)
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok((
        pool,
        DbInit {
            jwt_secret: Arc::new(secret.into_bytes()),
            generated_admin_password: generated,
        },
    ))
}

pub async fn get_setting(pool: &SqlitePool, key: &str) -> Result<Option<String>, sqlx::Error> {
    let row = sqlx::query("SELECT value FROM settings WHERE key = ?")
        .bind(key)
        .fetch_optional(pool)
        .await?;
    match row {
        Some(r) => Ok(Some(r.try_get("value")?)),
        None => Ok(None),
    }
}

pub async fn set_setting(pool: &SqlitePool, key: &str, value: &str) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO settings (key, value, modified_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, modified_at = excluded.modified_at")
        .bind(key)
        .bind(value)
        .bind(chrono::Utc::now().timestamp())
        .execute(pool)
        .await?;
    Ok(())
}
