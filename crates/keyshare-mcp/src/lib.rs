//! keyshare MCP connector (design §7). Bots authenticate with a bearer token; every tool runs
//! against that bot's own wallet and policy.

pub mod admin;
pub mod auth;
pub mod chain;
pub mod config;
pub mod cosigner;
pub mod exec;
pub mod hl;
pub mod policy;
pub mod server;
pub mod swap;

use std::sync::Arc;

use alloy::primitives::B256;
use axum::Router;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};

use crate::auth::Credentials;
use crate::chain::Chains;
use crate::config::Config;
use crate::exec::{DEFAULT_HOLD_SECS, Executor, Reload};
use crate::server::KeyshareServer;
use keyshare_core::policy_file::VersionGate;

/// Builds the executor from the config and the signed policy, and puts the policy in force.
/// Fails if the policy is unsigned, signed by the wrong key, invalid, or older than the newest
/// one this state directory has accepted.
pub async fn build(config: &Config, env: impl Fn(&str) -> Option<String>) -> Result<Executor, String> {
    let loaded = policy::load(config).map_err(|e| format!("policy {}: {e}", config.server.policy.display()))?;
    let gate = VersionGate::new(config.policy_state_path());
    gate.check(&loaded.reference).map_err(|e| e.to_string())?;
    let (wallet, cosigners, remote) = config.wallet(env, &loaded.set).map_err(|e| e.to_string())?;
    check_remote_cosigners(&remote, loaded.reference).await?;
    let chains = Arc::new(Chains::new(&config.chains).map_err(|e| e.to_string())?);
    let tokens = Arc::new(loaded.set.prices.clone());
    let hold = config.server.hold_secs.unwrap_or(DEFAULT_HOLD_SECS);
    let hl = config.hyperliquid(&loaded.set).map_err(|e| e.to_string())?;
    let exec = Executor::new(Arc::new(std::sync::Mutex::new(wallet)), chains, tokens, hold)
        .with_hyperliquid(hl)
        .with_modules(loaded.set.modules())
        .with_cosigners(cosigners);
    exec.apply_policy(loaded, &gate).await?;
    Ok(exec)
}

/// A remote co-signer that answers must hold the other half of the bot's key, or the server
/// refuses to start. One that doesn't answer is only a warning: signing for that bot is refused
/// (`THRESHOLD_UNAVAILABLE`) until it is back.
async fn check_remote_cosigners(
    remote: &[config::RemoteCheck],
    policy: keyshare_core::policy_file::PolicyRef,
) -> Result<(), String> {
    for r in remote {
        match r.cosigner.info().await {
            Ok(info) if info.address != r.address => {
                return Err(format!(
                    "bot {}: co-signer holds a share for {}, but this bot's share is for {}",
                    r.bot, info.address, r.address
                ));
            }
            Ok(info) if info.bot != r.bot => {
                return Err(format!(
                    "bot {}: the co-signer at its cosigner_url serves bot {:?}; set `bot = \"{}\"` in its cosigner.toml",
                    r.bot, info.bot, r.bot
                ));
            }
            Ok(info) if info.policy != Some(policy) => eprintln!(
                "warning: bot {}: co-signer has policy {:?}, this server {:?}; signing is refused until they match",
                r.bot, info.policy, policy
            ),
            Ok(_) => eprintln!("bot {}: co-signer reachable, same address and policy", r.bot),
            Err(e) => eprintln!("warning: bot {}: {}", r.bot, e.reason),
        }
    }
    Ok(())
}

/// Polls the policy file every `server.policy_reload_secs` (default 5) and loads a newly signed
/// version without a restart. Returns `None` when reloading is off.
pub fn spawn_policy_reload(exec: Arc<Executor>, config: Arc<Config>) -> Option<tokio::task::JoinHandle<()>> {
    let secs = config.server.policy_reload_secs.unwrap_or(5);
    if secs == 0 {
        return None;
    }
    Some(tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(secs));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            match exec.reload_policy(&config).await {
                Reload::Unchanged => {}
                Reload::Loaded(p) => eprintln!("policy version {} loaded ({})", p.version, p.hash),
                Reload::Rejected(why) => eprintln!("policy file refused, keeping the current policy: {why}"),
            }
        }
    }))
}

/// The HTTP app: `/mcp` behind bot auth; `/admin/*` for the owner; `/health` open.
pub fn app(
    exec: Arc<Executor>,
    creds: Credentials,
    admin_token_sha256: Option<B256>,
    allowed_hosts: &[String],
) -> Router {
    let mut config = StreamableHttpServerConfig::default();
    // Empty must not be passed to with_allowed_hosts. rmcp treats an empty list as "allow every
    // host", which turns the DNS-rebinding guard off. Empty keeps the crate default: localhost,
    // 127.0.0.1 and ::1. A non-empty list replaces that default with exactly those hosts.
    if !allowed_hosts.is_empty() {
        config = config.with_allowed_hosts(allowed_hosts.iter().cloned());
    }
    let tools_exec = exec.clone();
    let mcp = StreamableHttpService::new(
        move || Ok(KeyshareServer::new(tools_exec.clone())),
        Arc::new(LocalSessionManager::default()),
        config,
    );
    let admin = Router::new()
        .route("/admin/pending", axum::routing::get(admin::pending))
        .route("/admin/decide", axum::routing::post(admin::decide))
        .with_state(admin::AdminState { exec, token_sha256: admin_token_sha256 });
    Router::new()
        .nest_service("/mcp", mcp)
        .layer(axum::middleware::from_fn_with_state(creds, auth::require_bot))
        .merge(admin)
        .route("/health", axum::routing::get(|| async { "ok" }))
}
