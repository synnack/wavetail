use serde::Deserialize;
use std::error::Error;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio_rustls::TlsAcceptor;
use wavetail_core::{auth, remote::RemoteController, transport, ui_server, StateStore};

#[derive(Deserialize)]
struct UiConfig {
    listen: String,
    cert: PathBuf,
    key: PathBuf,
    controller_url: String,
    controller_cert: PathBuf,
    controller_key: PathBuf,
    controller_ca: PathBuf,
    #[serde(default)]
    clickhouse_url: Option<String>,
    #[serde(default)]
    session_secret: Option<String>,
    #[serde(default)]
    session_secret_file: Option<PathBuf>,
    #[serde(default)]
    session_ttl_s: Option<u64>,
    #[serde(default)]
    audit_log: Option<PathBuf>,
    /// Reserved for external OIDC integration. Local break-glass accounts
    /// remain available regardless.
    #[serde(default)]
    oidc_issuer: Option<String>,
    #[serde(default)]
    oidc_client_id: Option<String>,
    #[serde(default)]
    oidc_client_secret: Option<String>,
    #[serde(default)]
    oidc_redirect_uri: Option<String>,
    #[serde(default)]
    oidc_ca_file: Option<PathBuf>,
    #[serde(default)]
    oidc_role_claim: Option<String>,
}

fn load_config(path: &str) -> Result<UiConfig, Box<dyn Error>> {
    let text = std::fs::read_to_string(path)?;
    Ok(toml::from_str(&text)?)
}

fn load_secret(cfg: &UiConfig) -> Result<Vec<u8>, String> {
    if let Some(secret) = &cfg.session_secret {
        return Ok(secret.as_bytes().to_vec());
    }
    if let Some(path) = &cfg.session_secret_file {
        let s = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        return Ok(s.trim().as_bytes().to_vec());
    }
    Err("ui config requires session_secret or session_secret_file".into())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let first = args.next();
    if first.as_deref() == Some("--hash-password") {
        let password = args.next().ok_or("--hash-password requires a password argument")?;
        println!("{}", auth::hash_password(&password)?);
        return Ok(());
    }
    let config_path = match first {
        Some(flag) if flag == "--config" => args.next().ok_or("--config requires a path")?,
        Some(path) => path,
        None => "/etc/wavetail/ui.toml".to_string(),
    };
    let cfg = load_config(&config_path)?;
    let listen: SocketAddr = cfg.listen.parse()?;
    let secret = load_secret(&cfg)?;
    let ttl_ms = cfg.session_ttl_s.unwrap_or(8 * 3600) * 1000;
    let auth_state = Arc::new(auth::AuthState::new(Vec::new(), secret, ttl_ms)?);
    let remote = Arc::new(RemoteController::new(
        &cfg.controller_url,
        &cfg.controller_cert,
        &cfg.controller_key,
        &cfg.controller_ca,
    )?);
    wavetail_core::telemetry::set_clickhouse_url(cfg.clickhouse_url.clone());
    let oidc_fields = [
        cfg.oidc_issuer.is_some(),
        cfg.oidc_client_id.is_some(),
        cfg.oidc_client_secret.is_some(),
        cfg.oidc_redirect_uri.is_some(),
    ];
    let oidc = if oidc_fields.iter().all(|set| *set) {
        let (Some(issuer), Some(client_id), Some(client_secret), Some(redirect_uri)) = (
            cfg.oidc_issuer.clone(), cfg.oidc_client_id.clone(),
            cfg.oidc_client_secret.clone(), cfg.oidc_redirect_uri.clone(),
        ) else { unreachable!() };
        Some(Arc::new(wavetail_core::oidc::OidcClient::new(wavetail_core::oidc::OidcConfig {
            issuer, client_id, client_secret, redirect_uri,
            ca_file: cfg.oidc_ca_file.clone(),
            role_claim: cfg.oidc_role_claim.clone(),
        })?))
    } else if oidc_fields.iter().any(|set| *set) {
        return Err("OIDC config requires oidc_issuer, oidc_client_id, oidc_client_secret and oidc_redirect_uri".into());
    } else {
        None
    };
    let store = Arc::new(StateStore::new("ui"));
    let auth_state_sync = auth_state.clone();
    let server = Arc::new(ui_server::UiServer {
        store: store.clone(),
        remote: remote.clone(),
        auth: auth_state,
        audit_log: cfg.audit_log.clone(),
        oidc,
        oidc_pending: std::sync::Mutex::new(std::collections::HashMap::new()),
        oidc_attempts: std::sync::Mutex::new(std::collections::HashMap::new()),
    });
    // UI accounts/password hashes live in fleet.kdl and are editable through
    // wavetail. Poll the controller's active config and refresh the user table.
    let auth_remote = remote.clone();
    let users = auth_remote.json("GET", "/v1/config/active", None).await;
    if let Ok(v) = &users {
        if let Some(text) = v.get("config").and_then(|c| c.as_str()) {
            match auth::AuthState::users_from_fleet_text(text) {
                Ok(u) => { let _ = auth_state_sync.replace_users(u); }
                Err(e) => eprintln!("ui users from fleet: {e}"),
            }
        }
    }
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(2));
        loop {
            tick.tick().await;
            match auth_remote.json("GET", "/v1/config/active", None).await {
                Ok(v) => {
                    if let Some(text) = v.get("config").and_then(|c| c.as_str()) {
                        match auth::AuthState::users_from_fleet_text(text) {
                            Ok(users) => {
                                if let Err(e) = auth_state_sync.replace_users(users) {
                                    eprintln!("ui users refresh: {e}");
                                }
                            }
                            Err(e) => eprintln!("ui users parse: {e}"),
                        }
                    }
                }
                Err(e) => eprintln!("ui users poll: {e}"),
            }
        }
    });
    tokio::spawn(ui_server::sync_loop(store, remote));
    let acceptor = TlsAcceptor::from(transport::ui_server_config(&cfg.cert, &cfg.key)?);
    eprintln!("wavetail-ui listening on {listen} (controller {})", cfg.controller_url);
    ui_server::run_ui_server(listen, acceptor, server).await?;
    Ok(())
}
