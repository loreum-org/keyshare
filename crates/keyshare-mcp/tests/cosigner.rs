//! The co-signer as its own service: the connector holds only share 1 and calls the co-signer
//! over HTTP. The co-signer verifies the signed policy itself and keeps its own spend total and
//! audit log, so wiping or lying on the bot server doesn't get a signature its policy refuses.

#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use alloy::consensus::{SignableTransaction, TxEip1559, TxEnvelope};
use alloy::eips::Decodable2718;
use alloy::primitives::{Address, TxKind, U256, address};
use keyshare_core::audit::{AuditEntry, AuditEvent};
use keyshare_core::chainlog::ChainLog;
use keyshare_core::{RefusalCode, Signer};
use keyshare_mcp::auth::token_hash;
use keyshare_mcp::config::Config;
use keyshare_mcp::cosigner::{self, CosignerService, CosignerSettings};
use keyshare_mcp::exec::Executor;
use keyshare_mcp::policy::testing;
use keyshare_signer::threshold::{KeyShare, generate_2of2};

const CHAIN: u64 = 11155111;
const OWNER: Address = address!("0x1111111111111111111111111111111111111111");
const NOW: u64 = 1_800_000_000;
const TOKEN: &str = "cosigner-test-token";

fn shares() -> &'static (KeyShare, KeyShare) {
    static SHARES: OnceLock<(KeyShare, KeyShare)> = OnceLock::new();
    SHARES.get_or_init(|| generate_2of2().unwrap())
}

/// An old-style single-file config; `testing::write_signed` splits it and signs the policy.
fn config_text(state: &Path, share: &Path, url: &str, daily_cap: u64) -> String {
    format!(
        r#"
        [server]
        listen = "127.0.0.1:0"
        state_dir = "{state}"
        policy_reload_secs = 0

        [[prices]]
        chain_id = {CHAIN}
        decimals = 18
        usd = "2000"

        [bots.bot]
        credential_sha256 = "0x0000000000000000000000000000000000000000000000000000000000000000"
        [bots.bot.threshold]
        share = "{share}"
        cosigner_url = "{url}"
        cosigner_token_env = "COSIGNER_TOKEN"
        [bots.bot.policy]
        chains = [{CHAIN}]
        per_tx_cap_usd = 200
        daily_cap_usd = {daily_cap}
        recipients_allow = ["{OWNER}"]
        "#,
        state = state.display(),
        share = share.display(),
    )
}

fn env(var: &str) -> Option<String> {
    (var == "COSIGNER_TOKEN").then(|| TOKEN.to_string())
}

struct Cosigner {
    url: String,
    svc: Arc<CosignerService>,
    dir: PathBuf,
}

impl Cosigner {
    fn policy(&self) -> PathBuf {
        self.dir.join("policy.toml")
    }

    fn audit(&self) -> Vec<AuditEntry> {
        let (_, entries): (ChainLog<AuditEntry>, _) = ChainLog::open(self.dir.join("state/audit.jsonl")).unwrap();
        entries
    }
}

/// Starts a co-signer on its own port with its own folder and its own copy of `policy_src`.
async fn start_cosigner(dir: &Path, share: &KeyShare, policy_src: &Path) -> Cosigner {
    std::fs::create_dir_all(dir).unwrap();
    share.save(&dir.join("cosigner.share.json")).unwrap();
    std::fs::copy(policy_src, dir.join("policy.toml")).unwrap();
    std::fs::copy(keyshare_mcp::policy::sig_path(policy_src), dir.join("policy.toml.sig")).unwrap();
    let settings = CosignerSettings {
        listen: "127.0.0.1:0".into(),
        state_dir: dir.join("state"),
        spend_anchor: Some(dir.join("anchor/spend.anchor.json")),
        share: dir.join("cosigner.share.json"),
        bot: "bot".into(),
        client_token_sha256: token_hash(TOKEN),
        policy: dir.join("policy.toml"),
        policy_signers: vec![testing::owner().address()],
        admin_keys: vec![],
        policy_reload_secs: Some(0),
    };
    let svc = Arc::new(CosignerService::open(settings).unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(axum::serve(listener, cosigner::app(svc.clone())).into_future());
    Cosigner { url, svc, dir: dir.to_path_buf() }
}

/// Writes the bot server's folder (share 1 only) and config pointing at `url`.
fn bot_config(dir: &Path, state: &str, url: &str, daily_cap: u64) -> Config {
    let share = dir.join("share.json");
    if !share.exists() {
        shares().0.save(&share).unwrap();
    }
    let path = testing::write_signed(dir, &config_text(&dir.join(state), &share, url, daily_cap));
    Config::load(&path).unwrap()
}

fn send(dollars: u64, nonce: u64) -> TxEip1559 {
    TxEip1559 {
        chain_id: CHAIN,
        nonce,
        gas_limit: 21_000,
        max_fee_per_gas: 1,
        max_priority_fee_per_gas: 1,
        to: TxKind::Call(OWNER),
        // $2000 per ETH: 1 dollar = 0.0005 ETH.
        value: U256::from(dollars) * U256::from(5 * 10u64.pow(14)),
        ..Default::default()
    }
}

async fn sign(exec: &Executor, id: &str, tx: TxEip1559) -> Result<alloy::primitives::Bytes, keyshare_core::Refusal> {
    let id = id.to_string();
    exec.with_wallet(move |w| w.sign_transaction("bot", &id, tx, NOW)).await.unwrap().map(|s| s.raw)
}

#[tokio::test(flavor = "multi_thread")]
async fn remote_cosigner_signs_and_logs_on_its_own_side() {
    let (bot_share, co_share) = shares();
    let dir = tempfile::tempdir().unwrap();
    let bot_dir = dir.path().join("bot");
    std::fs::create_dir_all(&bot_dir).unwrap();
    // The co-signer's URL isn't known until it listens; sign a policy first, then point at it.
    let config = bot_config(&bot_dir, "state", "http://127.0.0.1:1", 1000);
    let co = start_cosigner(&dir.path().join("co"), co_share, &config.server.policy).await;
    let config = Config::load(&rewrite_url(&bot_dir, &co.url)).unwrap();

    let exec = keyshare_mcp::build(&config, env).await.unwrap();
    assert_eq!(exec.wallet().lock().unwrap().address("bot").unwrap(), bot_share.address());
    assert!(!bot_dir.join("cosigner.share.json").exists(), "the bot server never has share 2");

    let raw = sign(&exec, "a", send(50, 0)).await.unwrap();
    let env = TxEnvelope::decode_2718(&mut raw.as_ref()).unwrap();
    let sig = *env.as_eip1559().unwrap().signature();
    assert_eq!(sig.recover_address_from_prehash(&send(50, 0).signature_hash()).unwrap(), bot_share.address());

    let events: Vec<AuditEvent> = co.audit().into_iter().filter(|e| e.request_id == "a").map(|e| e.event).collect();
    assert_eq!(events, vec![AuditEvent::Requested, AuditEvent::Signed]);
    assert_eq!(co.svc.info().address, bot_share.address());
}

/// Rewrites only the URL in the bot's config, keeping its signed policy.
fn rewrite_url(bot_dir: &Path, url: &str) -> PathBuf {
    let path = bot_dir.join("keyshare.toml");
    let mut table: toml::Table = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    table["bots"]["bot"]["threshold"].as_table_mut().unwrap().insert("cosigner_url".into(), url.into());
    std::fs::write(&path, toml::to_string(&table).unwrap()).unwrap();
    path
}

#[tokio::test(flavor = "multi_thread")]
async fn wiping_the_bot_server_does_not_reset_the_cosigner_total() {
    let (_, co_share) = shares();
    let dir = tempfile::tempdir().unwrap();
    let bot_dir = dir.path().join("bot");
    std::fs::create_dir_all(&bot_dir).unwrap();
    let config = bot_config(&bot_dir, "state-a", "http://127.0.0.1:1", 300);
    let co = start_cosigner(&dir.path().join("co"), co_share, &config.server.policy).await;
    let config = Config::load(&rewrite_url(&bot_dir, &co.url)).unwrap();
    let exec = keyshare_mcp::build(&config, env).await.unwrap();
    // $199 plus gas: just under the $200 per-send cap.
    sign(&exec, "a", send(199, 0)).await.unwrap();
    drop(exec);

    // The host starts over with an empty state folder. Its own total is $0; the co-signer's is $199.
    let mut table: toml::Table =
        toml::from_str(&std::fs::read_to_string(bot_dir.join("keyshare.toml")).unwrap()).unwrap();
    let fresh = bot_dir.join("state-b").display().to_string();
    table["server"].as_table_mut().unwrap().insert("state_dir".into(), fresh.into());
    std::fs::write(bot_dir.join("keyshare.toml"), toml::to_string(&table).unwrap()).unwrap();
    let config = Config::load(&bot_dir.join("keyshare.toml")).unwrap();
    let exec = keyshare_mcp::build(&config, env).await.unwrap();
    let r = sign(&exec, "b", send(150, 1)).await.unwrap_err();
    assert_eq!(r.code, RefusalCode::CapExceeded, "{r:?}");
    assert!(r.reason.starts_with("co-signer:"), "{r:?}");
    let r = sign(&exec, "a", send(10, 1)).await.unwrap_err();
    assert_eq!(r.code, RefusalCode::NonceReused, "{r:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn cosigner_verifies_its_own_policy_and_refuses_a_different_one() {
    let (_, co_share) = shares();
    let dir = tempfile::tempdir().unwrap();
    let bot_dir = dir.path().join("bot");
    std::fs::create_dir_all(&bot_dir).unwrap();
    let config = bot_config(&bot_dir, "state", "http://127.0.0.1:1", 1000);
    let co = start_cosigner(&dir.path().join("co"), co_share, &config.server.policy).await;
    let config = Config::load(&rewrite_url(&bot_dir, &co.url)).unwrap();
    let exec = keyshare_mcp::build(&config, env).await.unwrap();

    // A looser policy written to the co-signer's copy without the owner's signature is refused;
    // the co-signer keeps its policy.
    let before = co.svc.info().policy;
    let mut table: toml::Table =
        toml::from_str(&std::fs::read_to_string(co.policy()).unwrap().replace("1000", "100000")).unwrap();
    table.insert("version".into(), 2.into());
    let looser = toml::to_string(&table).unwrap();
    std::fs::write(co.policy(), &looser).unwrap();
    match co.svc.reload() {
        Some(Err(why)) => assert!(why.contains("not a configured policy signer"), "{why}"),
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert_eq!(co.svc.info().policy, before);

    // The owner signs version 2 for the co-signer only. The bot server is still on version 1, so
    // the two don't agree and nothing is signed until they do.
    testing::write_policy(&co.policy(), &looser);
    assert!(matches!(co.svc.reload(), Some(Ok(p)) if p.version == 2));
    let r = sign(&exec, "a", send(10, 0)).await.unwrap_err();
    assert_eq!(r.code, RefusalCode::PolicyMismatch, "{r:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_token_down_cosigner_and_wrong_share() {
    let (_, co_share) = shares();
    let dir = tempfile::tempdir().unwrap();
    let bot_dir = dir.path().join("bot");
    std::fs::create_dir_all(&bot_dir).unwrap();
    let config = bot_config(&bot_dir, "state", "http://127.0.0.1:1", 1000);
    let co = start_cosigner(&dir.path().join("co"), co_share, &config.server.policy).await;
    let config = Config::load(&rewrite_url(&bot_dir, &co.url)).unwrap();

    // Wrong token: the co-signer answers 401, nothing is signed.
    let exec = keyshare_mcp::build(&config, |v| (v == "COSIGNER_TOKEN").then(|| "nope".to_string())).await.unwrap();
    let r = sign(&exec, "a", send(10, 0)).await.unwrap_err();
    assert_eq!(r.code, RefusalCode::ThresholdUnavailable, "{r:?}");
    drop(exec);

    // Co-signer not running: the server starts (with a warning) and refuses to sign.
    let config = Config::load(&rewrite_url(&bot_dir, "http://127.0.0.1:1")).unwrap();
    let exec = keyshare_mcp::build(&config, env).await.unwrap();
    let r = sign(&exec, "b", send(10, 0)).await.unwrap_err();
    assert_eq!(r.code, RefusalCode::ThresholdUnavailable, "{r:?}");
    drop(exec);

    // A co-signer holding a share of a different key: the server refuses to start.
    let (_, other) = generate_2of2().unwrap();
    let wrong = start_cosigner(&dir.path().join("wrong"), &other, &config.server.policy).await;
    let config = Config::load(&rewrite_url(&bot_dir, &wrong.url)).unwrap();
    let err = keyshare_mcp::build(&config, env).await.err().unwrap();
    assert!(err.contains("co-signer holds a share for"), "{err}");
}

#[test]
fn cosigner_url_must_be_https_off_loopback() {
    assert!(cosigner::check_url("https://cosigner.example.com").is_ok());
    assert!(cosigner::check_url("http://127.0.0.1:9090").is_ok());
    assert!(cosigner::check_url("http://localhost:9090").is_ok());
    assert!(cosigner::check_url("http://cosigner.example.com").is_err());
    assert!(cosigner::check_url("ftp://cosigner.example.com").is_err());
}

/// Key generation over HTTP: each side writes only its own share, and the pair signs.
#[tokio::test(flavor = "multi_thread")]
async fn two_machine_keygen_then_sign() {
    use keyshare_mcp::cosigner::KeygenService;
    let dir = tempfile::tempdir().unwrap();
    let co_dir = dir.path().join("co");
    let settings = |share: PathBuf| CosignerSettings {
        listen: "127.0.0.1:0".into(),
        state_dir: co_dir.join("state"),
        spend_anchor: None,
        share,
        bot: "bot".into(),
        client_token_sha256: token_hash(TOKEN),
        policy: co_dir.join("policy.toml"),
        policy_signers: vec![testing::owner().address()],
        admin_keys: vec![],
        policy_reload_secs: Some(0),
    };
    let co_share_path = co_dir.join("keys/cosigner.share.json");
    let keygen = Arc::new(KeygenService::open(&settings(co_share_path.clone())).unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(axum::serve(listener, cosigner::keygen_app(keygen.clone())).into_future());

    // A wrong token is refused before any key material is exchanged.
    let err = cosigner::remote_keygen(&url, "nope").await.unwrap_err();
    assert!(err.contains("401"), "{err}");
    assert!(!co_share_path.exists());

    let bot_share = cosigner::remote_keygen(&url, TOKEN).await.unwrap();
    assert_eq!(keygen.finished().await, bot_share.address());
    let co_share = KeyShare::load(&co_share_path).unwrap();
    assert_eq!(co_share.address(), bot_share.address());
    assert_eq!((bot_share.index(), co_share.index()), (1, 2));

    // The service is done; it won't run a second key generation.
    assert!(cosigner::remote_keygen(&url, TOKEN).await.unwrap_err().contains("409"));
    // And a new one refuses to start over an existing share.
    assert!(KeygenService::open(&settings(co_share_path.clone())).is_err());

    // The pair signs through the co-signer service.
    let bot_dir = dir.path().join("bot");
    std::fs::create_dir_all(&bot_dir).unwrap();
    bot_share.save(&bot_dir.join("share.json")).unwrap();
    let config = bot_config(&bot_dir, "state", "http://127.0.0.1:1", 1000);
    let co = start_cosigner(&dir.path().join("co-serve"), &co_share, &config.server.policy).await;
    let config = Config::load(&rewrite_url(&bot_dir, &co.url)).unwrap();
    let exec = keyshare_mcp::build(&config, env).await.unwrap();
    let raw = sign(&exec, "a", send(10, 0)).await.unwrap();
    let env = TxEnvelope::decode_2718(&mut raw.as_ref()).unwrap();
    let sig = *env.as_eip1559().unwrap().signature();
    assert_eq!(sig.recover_address_from_prehash(&send(10, 0).signature_hash()).unwrap(), bot_share.address());
}

/// The co-signer's own spend log is anchored too: deleting its state folder stops signing
/// instead of starting its daily total over.
#[tokio::test(flavor = "multi_thread")]
async fn deleting_the_cosigner_state_is_caught_by_its_anchor() {
    let (_, co_share) = shares();
    let dir = tempfile::tempdir().unwrap();
    let bot_dir = dir.path().join("bot");
    std::fs::create_dir_all(&bot_dir).unwrap();
    let config = bot_config(&bot_dir, "state", "http://127.0.0.1:1", 1000);
    let co_dir = dir.path().join("co");
    let co = start_cosigner(&co_dir, co_share, &config.server.policy).await;
    let config = Config::load(&rewrite_url(&bot_dir, &co.url)).unwrap();
    let exec = keyshare_mcp::build(&config, env).await.unwrap();
    sign(&exec, "a", send(10, 0)).await.unwrap();
    drop(exec);
    drop(co);

    // Someone wipes the co-signer's state folder (but not its anchor, on another disk).
    std::fs::remove_dir_all(co_dir.join("state")).unwrap();
    let settings = CosignerSettings {
        listen: "127.0.0.1:0".into(),
        state_dir: co_dir.join("state"),
        spend_anchor: Some(co_dir.join("anchor/spend.anchor.json")),
        share: co_dir.join("cosigner.share.json"),
        bot: "bot".into(),
        client_token_sha256: token_hash(TOKEN),
        policy: co_dir.join("policy.toml"),
        policy_signers: vec![testing::owner().address()],
        admin_keys: vec![],
        policy_reload_secs: Some(0),
    };
    let svc = Arc::new(CosignerService::open(settings).unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(axum::serve(listener, cosigner::app(svc)).into_future());
    let mut table: toml::Table =
        toml::from_str(&std::fs::read_to_string(bot_dir.join("keyshare.toml")).unwrap()).unwrap();
    let fresh = bot_dir.join("state-b").display().to_string();
    table["server"].as_table_mut().unwrap().insert("state_dir".into(), fresh.into());
    std::fs::write(bot_dir.join("keyshare.toml"), toml::to_string(&table).unwrap()).unwrap();
    let config = Config::load(&rewrite_url(&bot_dir, &url)).unwrap();
    let exec = keyshare_mcp::build(&config, env).await.unwrap();
    let r = sign(&exec, "b", send(10, 1)).await.unwrap_err();
    assert_eq!(r.code, RefusalCode::CounterBehindAnchor, "{r:?}");
}
