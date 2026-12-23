use super::{schema, ApiError, ApiState};
use axum::extract::Extension;
use axum::Json;
use ldap3::{LdapConnAsync, LdapConnSettings, Scope, SearchEntry};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::SqlitePool;

#[derive(Debug, Clone, Deserialize, Default)]
pub struct LdapConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default, alias = "baseDn", alias = "base")]
    pub base_dn: String,
    #[serde(default, alias = "bindDn")]
    pub bind_dn: String,
    #[serde(default, alias = "bindPassword")]
    pub bind_password: String,
    #[serde(default, alias = "userFilter")]
    pub user_filter: String,
    #[serde(default, alias = "useTls")]
    pub use_tls: bool,
    #[serde(default)]
    pub starttls: bool,
    #[serde(default, alias = "usernameAttr")]
    pub username_attr: String,
    #[serde(default, alias = "emailAttr")]
    pub email_attr: String,
    #[serde(default, alias = "displayNameAttr")]
    pub display_name_attr: String,
}

fn default_port() -> u16 {
    389
}

#[derive(Debug, Clone)]
pub struct LdapUser {
    pub dn: String,
    pub username: String,
    pub display_name: String,
    pub email: String,
}

pub async fn load_config(pool: &SqlitePool) -> Result<Option<LdapConfig>, ApiError> {
    let raw = schema::get_setting(pool, "ldap_config").await?.unwrap_or_default();
    if raw.trim().is_empty() {
        return Ok(None);
    }
    let cfg: LdapConfig = serde_json::from_str(&raw).unwrap_or_default();
    if !cfg.enabled || cfg.host.trim().is_empty() || cfg.base_dn.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some(cfg))
}

fn escape_filter(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 8);
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\5c"),
            '*' => out.push_str("\\2a"),
            '(' => out.push_str("\\28"),
            ')' => out.push_str("\\29"),
            '\0' => out.push_str("\\00"),
            other => out.push(other),
        }
    }
    out
}

fn filter_for(cfg: &LdapConfig, username: &str) -> String {
    let escaped = escape_filter(username);
    let template = if cfg.user_filter.trim().is_empty() {
        "(|(uid={0})(sAMAccountName={0})(mail={0})(cn={0}))"
    } else {
        cfg.user_filter.trim()
    };
    let mut filter = template.replace("{0}", &escaped);
    if !filter.starts_with('(') {
        filter = format!("({filter})");
    }
    filter
}

async fn connect(cfg: &LdapConfig) -> Result<ldap3::Ldap, String> {
    let scheme = if cfg.use_tls { "ldaps" } else { "ldap" };
    let url = format!("{scheme}://{}:{}", cfg.host.trim(), cfg.port);
    let mut settings = LdapConnSettings::new();
    if cfg.starttls && !cfg.use_tls {
        settings = settings.set_starttls(true);
    }
    let (conn, ldap) = LdapConnAsync::with_settings(settings, &url)
        .await
        .map_err(|e| format!("LDAP connect error: {e}"))?;
    ldap3::drive!(conn);
    Ok(ldap)
}

fn first_attr(entry: &SearchEntry, names: &[&str]) -> Option<String> {
    for name in names {
        if let Some(values) = entry.attrs.get(*name) {
            if let Some(v) = values.first() {
                if !v.trim().is_empty() {
                    return Some(v.clone());
                }
            }
        }
    }
    None
}

/// Verify a username/password pair against the configured directory.
/// Returns Ok(None) when LDAP is disabled or the credentials are rejected.
pub async fn authenticate(
    pool: &SqlitePool,
    username: &str,
    password: &str,
) -> Result<Option<LdapUser>, ApiError> {
    let cfg = match load_config(pool).await {
        Ok(Some(cfg)) => cfg,
        Ok(None) => return Ok(None),
        Err(err) => {
            hbb_common::log::warn!("LDAP configuration error: {err}");
            return Ok(None);
        }
    };
    if username.trim().is_empty() || password.is_empty() {
        return Ok(None);
    }
    match authenticate_inner(&cfg, username, password).await {
        Ok(user) => Ok(user),
        Err(err) => {
            hbb_common::log::warn!("LDAP authentication error: {err}");
            Ok(None)
        }
    }
}

async fn authenticate_inner(
    cfg: &LdapConfig,
    username: &str,
    password: &str,
) -> Result<Option<LdapUser>, String> {
    let mut ldap = connect(cfg).await?;
    if !cfg.bind_dn.trim().is_empty() {
        ldap.simple_bind(cfg.bind_dn.trim(), &cfg.bind_password)
            .await
            .map_err(|e| format!("LDAP bind error: {e}"))?
            .success()
            .map_err(|e| format!("LDAP bind failed: {e}"))?;
    }
    let attrs = vec!["uid", "sAMAccountName", "mail", "userPrincipalName", "displayName", "cn"];
    let filter = filter_for(cfg, username);
    let (results, _) = ldap
        .search(cfg.base_dn.trim(), Scope::Subtree, &filter, attrs)
        .await
        .map_err(|e| format!("LDAP search error: {e}"))?
        .success()
        .map_err(|e| format!("LDAP search failed: {e}"))?;
    let entries: Vec<SearchEntry> = results.into_iter().map(SearchEntry::construct).collect();
    let _ = ldap.unbind().await;
    if entries.len() != 1 {
        return Ok(None);
    }
    let entry = &entries[0];
    let mut user_ldap = connect(cfg).await?;
    let bind_ok = user_ldap
        .simple_bind(&entry.dn, password)
        .await
        .map(|r| r.success().is_ok())
        .unwrap_or(false);
    let _ = user_ldap.unbind().await;
    if !bind_ok {
        return Ok(None);
    }
    let username_attr = if cfg.username_attr.trim().is_empty() { "uid" } else { cfg.username_attr.trim() };
    let email_attr = if cfg.email_attr.trim().is_empty() { "mail" } else { cfg.email_attr.trim() };
    let display_attr = if cfg.display_name_attr.trim().is_empty() { "displayName" } else { cfg.display_name_attr.trim() };
    let mut names: Vec<&str> = vec![username_attr, "sAMAccountName", "uid", "cn"];
    names.dedup();
    let name = first_attr(entry, &names).unwrap_or_else(|| username.to_string());
    let email = first_attr(entry, &[email_attr, "mail", "userPrincipalName"]).unwrap_or_default();
    let display_name = first_attr(entry, &[display_attr, "displayName", "cn"]).unwrap_or_else(|| name.clone());
    Ok(Some(LdapUser {
        dn: entry.dn.clone(),
        username: name,
        display_name,
        email,
    }))
}

