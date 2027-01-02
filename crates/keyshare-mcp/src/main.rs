use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use keyshare_core::Signer;
use keyshare_core::killswitch::KillSwitch;
use keyshare_mcp::auth::new_token;
use keyshare_mcp::config::Config;
use keyshare_mcp::{hl, policy};
use keyshare_signer::{LocalSigner, threshold};

const USAGE: &str = "\
usage:
  keyshare-mcp serve <config.toml>             run the connector
  keyshare-mcp cosigner-serve <cosigner.toml>  run a threshold bot's co-signer as its own service
  keyshare-mcp cosigner-keygen <cosigner.toml> on the co-signer's machine: wait for the bot server's
                                               threshold-keygen, write share 2 to `share`, and exit
  keyshare-mcp new-token                       print a bot token and its sha256 for the config
  keyshare-mcp freeze <config.toml> [bot]      kill switch on (all bots, or one)
  keyshare-mcp unfreeze <config.toml> [bot]    kill switch off
  keyshare-mcp hl-approve-agent <config.toml> <bot> [hours]
                                               new Hyperliquid testnet agent key for a bot,
                                               approved by its wallet key (default 48 hours)
  keyshare-mcp policy-hash <policy.toml>       print the policy's version, hash and the message to sign
  keyshare-mcp policy-sign <policy.toml> <KEY_ENV>
                                               sign it with the key in that environment variable
                                               and write <policy.toml>.sig (testnet convenience)
  keyshare-mcp policy-verify <policy.toml> <audit.jsonl>
                                               re-check every logged decision made under this policy
  keyshare-mcp policy-migrate <old-config.toml> <new-config.toml> <policy.toml>
                                               split an old config with inline rules into a config
                                               and an unsigned version-1 policy
  keyshare-mcp threshold-keygen <config.toml> <bot>
                                               new 2-of-2 key generated with the bot's co-signer
                                               service (cosigner_url): each machine makes and keeps
                                               its own share; writes the bot's `share`
  keyshare-mcp threshold-keygen <dir>          both shares on this machine (testnet): writes
                                               <dir>/share.json and <dir>/cosigner.share.json
  keyshare-mcp threshold-refresh <share.json> <cosigner.share.json>
                                               re-randomize both shares in place; same address";

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["serve", path] => serve(PathBuf::from(path)).await,
        ["cosigner-serve", path] => cosigner_serve(Path::new(path)).await,
        ["cosigner-keygen", path] => cosigner_keygen(Path::new(path)).await,
        ["threshold-keygen", config, bot] => remote_keygen(Path::new(config), bot).await,
        ["new-token"] => {
            let (token, hash) = new_token();
            println!("token:             {token}\ncredential_sha256: \"{hash}\"");
            Ok(())
        }
        ["freeze", path, rest @ ..] if rest.len() <= 1 => kill(path, rest.first().copied(), true),
        ["unfreeze", path, rest @ ..] if rest.len() <= 1 => kill(path, rest.first().copied(), false),
        ["hl-approve-agent", path, bot] => approve_agent(path, bot, 48).await,
        ["hl-approve-agent", path, bot, hours] => match hours.parse() {
            Ok(h) if (1..=24 * 7).contains(&h) => approve_agent(path, bot, h).await,
            _ => Err("hours must be 1 to 168".into()),
        },
        ["policy-hash", path] => policy_hash(path),
        ["policy-sign", path, key_env] => policy_sign(path, key_env),
        ["policy-verify", path, audit] => policy_verify(path, audit),
        ["policy-migrate", old, new, out] => policy_migrate(old, new, out),
        ["threshold-keygen", dir] => threshold_keygen(Path::new(dir)),
        ["threshold-refresh", share, co] => threshold_refresh(Path::new(share), Path::new(co)),
        _ => Err(USAGE.into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

async fn cosigner_serve(path: &Path) -> Result<()> {
    use keyshare_mcp::cosigner::{self, CosignerConfig, CosignerService};
    let config = CosignerConfig::load(path)?;
    match &config.cosigner.spend_anchor {
        None => {
            eprintln!("warning: no spend_anchor; deleting or restoring the state folder would reset the daily totals")
        }
        Some(a) if a.starts_with(&config.cosigner.state_dir) => {
            eprintln!(
                "warning: spend_anchor is inside state_dir; put it on another disk so a restored or deleted state dir is caught"
            )
        }
        Some(_) => {}
    }
    let svc = Arc::new(tokio::task::spawn_blocking(move || CosignerService::open(config.cosigner)).await??);
    let info = svc.info();
    eprintln!("co-signer for bot {}: {}", info.bot, info.address);
    if let Some(p) = info.policy {
        eprintln!("policy version {} ({})", p.version, p.hash);
    }
    let listen = listen_addr(svc.listen());
    cosigner::spawn_reload(svc.clone());
    let listener = tokio::net::TcpListener::bind(&listen).await?;
    eprintln!("listening on {}", listener.local_addr()?);
    axum::serve(listener, cosigner::app(svc))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

fn listen_addr(configured: &str) -> String {
    match std::env::var("PORT").ok().as_deref().map(str::trim).filter(|p| !p.is_empty()) {
        Some(p) => format!("0.0.0.0:{p}"),
        None => configured.to_string(),
    }
}

async fn cosigner_keygen(path: &Path) -> Result<()> {
    use keyshare_mcp::cosigner::{self, CosignerConfig, KeygenService};
    let config = CosignerConfig::load(path)?;
    let svc = Arc::new(KeygenService::open(&config.cosigner)?);
    let listener = tokio::net::TcpListener::bind(listen_addr(&config.cosigner.listen)).await?;
    eprintln!(
        "waiting for key generation from bot {} on {} (run `keyshare-mcp threshold-keygen <config.toml> {}` on the bot server)",
        config.cosigner.bot,
        listener.local_addr()?,
        config.cosigner.bot
    );
    let done = svc.clone();
    let share_path = config.cosigner.share.clone();
    axum::serve(listener, cosigner::keygen_app(svc))
        .with_graceful_shutdown(async move {
            tokio::select! {
                a = done.finished() => {
                    // Let the last answer reach the bot before the listener closes.
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    eprintln!("address: {a}\nco-signer share written to {}", share_path.display());
                }
                _ = tokio::signal::ctrl_c() => {}
            }
        })
        .await?;
    if !config.cosigner.share.exists() {
        return Err("stopped before key generation finished; no share written".into());
    }
    eprintln!("start the co-signer with: keyshare-mcp cosigner-serve {}", path.display());
    Ok(())
}

async fn remote_keygen(path: &Path, bot: &str) -> Result<()> {
    let config = Config::load(path)?;
    let t = config
        .bots
        .get(bot)
        .ok_or_else(|| format!("no bot {bot:?} in {}", path.display()))?
        .threshold
        .clone()
        .ok_or_else(|| format!("bot {bot} has no [bots.{bot}.threshold] section"))?;
    let (url, token_env) = match (&t.cosigner_url, &t.cosigner_token_env) {
        (Some(u), Some(e)) => (u.clone(), e.clone()),
        _ => {
            return Err(
                format!("bot {bot} needs cosigner_url and cosigner_token_env for two-machine key generation").into()
            );
        }
    };
    if t.share.exists() {
        return Err(format!("{} already exists; key generation never replaces a share", t.share.display()).into());
    }
    let token = std::env::var(&token_env).map_err(|_| format!("set {token_env} to the co-signer's token"))?;
    eprintln!("generating a key with the co-signer at {url}...");
    let share = keyshare_mcp::cosigner::remote_keygen(&url, &token).await?;
    if let Err(e) = share.save_new(&t.share) {
        return Err(format!(
            "{e}. The co-signer has already saved its half of {}: delete its share file and run both commands again",
            share.address()
        )
        .into());
    }
    println!(
        "address: {}\nbot share written to {}\nThe co-signer wrote its own share; this machine never saw it.",
        share.address(),
        t.share.display()
    );
    Ok(())
}

async fn serve(path: PathBuf) -> Result<()> {
    let config = Config::load(&path)?;
    let creds = Arc::new(config.credentials()?);
    if config.anchor_in_state_dir() {
        eprintln!(
            "warning: spend_anchor is inside state_dir; put it on another disk so a restored or deleted state dir is caught"
        );
    }
    let exec = Arc::new(keyshare_mcp::build(&config, |var| std::env::var(var).ok()).await?);
    if let Some(p) = exec.active_policy() {
        eprintln!("policy version {} ({}), signed by {}", p.reference.version, p.reference.hash, p.signer);
    }
    for bot in config.bots.keys() {
        let b = bot.clone();
        eprintln!("bot {bot}: {}", exec.with_wallet(move |w| w.address(&b)).await??);
    }
    let port = std::env::var("PORT").ok();
    let listen = config.server.bind_addr(port.as_deref())?;
    let extra_hosts = std::env::var("KEYSHARE_ALLOWED_HOSTS").ok();
    let allowed_hosts = config.server.effective_allowed_hosts(extra_hosts.as_deref());
    let admin_token = config.server.admin_token_sha256;
    let config = Arc::new(config);
    keyshare_mcp::spawn_policy_reload(exec.clone(), config.clone());
    let app = keyshare_mcp::app(exec, creds, admin_token, &allowed_hosts);
    let listener = tokio::net::TcpListener::bind(&listen).await?;
    eprintln!("listening on {}", listener.local_addr()?);
    if allowed_hosts.is_empty() {
        eprintln!("allowed hosts: default (localhost, 127.0.0.1, ::1)");
    } else {
        eprintln!("allowed hosts: {}", allowed_hosts.join(", "));
    }
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

fn kill(path: &str, bot: Option<&str>, on: bool) -> Result<()> {
    let config = Config::load(path.as_ref())?;
    std::fs::create_dir_all(&config.server.state_dir)?;
    let state = KillSwitch::new(config.state_paths().kill_switch).set(bot, on)?;
    println!("{}", serde_json::to_string_pretty(&state)?);
    Ok(())
}

async fn approve_agent(path: &str, bot: &str, hours: u64) -> Result<()> {
    let config = Config::load(path.as_ref())?;
    let saved = hl::approve_agent(&config, bot, hours, |var| std::env::var(var).ok()).await?;
    println!("approved agent {} until {} (unix ms)", saved.address, saved.valid_until_ms);
    println!("saved to {}", saved.path.display());
    Ok(())
}

fn threshold_keygen(dir: &Path) -> Result<()> {
    let (share, co) = threshold::generate_2of2()?;
    let (a, b) = (dir.join("share.json"), dir.join("cosigner.share.json"));
    for path in [&a, &b] {
        if path.exists() {
            return Err(format!("{} already exists; not overwriting a key share", path.display()).into());
        }
    }
    share.save_new(&a)?;
    if let Err(e) = co.save_new(&b) {
        return Err(format!(
            "{e}. {} was written but is useless without its pair: delete it and run threshold-keygen again",
            a.display()
        )
        .into());
    }
    println!(
        "address: {}
bot share:       {}
co-signer share: {}

In the config:
  [bots.<name>.threshold]
  share = \"{}\"
  cosigner_share = \"{}\"\n\nBack up each share separately. Keeping both in one place (or one backup) is the same as\nkeeping the full key.",
        share.address(),
        a.display(),
        b.display(),
        a.display(),
        b.display()
    );
    Ok(())
}

fn threshold_refresh(share_path: &Path, co_path: &Path) -> Result<()> {
    let (share, co) = (threshold::KeyShare::load(share_path)?, threshold::KeyShare::load(co_path)?);
    let (share2, co2) = threshold::refresh_2of2(&share, &co)?;
    // Write both new shares before replacing either, so a failure leaves a matching pair.
    let (tmp_a, tmp_b) = (share_path.with_extension("new"), co_path.with_extension("new"));
    share2.save(&tmp_a)?;
    co2.save(&tmp_b)?;
    std::fs::rename(&tmp_a, share_path)?;
    if let Err(e) = std::fs::rename(&tmp_b, co_path) {
        return Err(format!(
            "{} now holds the new bot share but {} could not be replaced ({e}). The two don't \
             combine. Move {} over {} by hand before starting the server.",
            share_path.display(),
            co_path.display(),
            tmp_b.display(),
            co_path.display()
        )
        .into());
    }
    println!(
        "refreshed both shares; address unchanged: {}\nrestart the server: it keeps the old shares in memory until then",
        share2.address()
    );
    Ok(())
}

fn policy_hash(path: &str) -> Result<()> {
    let doc = policy::read_doc(Path::new(path))?;
    println!(
        "version: {}\nhash:    {}\n\nmessage to sign (EIP-191 personal_sign):\n{}",
        doc.reference.version,
        doc.reference.hash,
        doc.signing_message()
    );
    Ok(())
}

fn policy_sign(path: &str, key_env: &str) -> Result<()> {
    let doc = policy::read_doc(Path::new(path))?;
    let key = std::env::var(key_env).map_err(|_| format!("{key_env} is not set"))?;
    let signer = LocalSigner::from_hex(&key)?;
    let sig = signer.sign_message(doc.signing_message().as_bytes())?;
    let out = policy::sig_path(Path::new(path));
    std::fs::write(&out, format!("{sig}\n"))?;
    println!(
        "signed version {} ({}) as {}\nwrote {}",
        doc.reference.version,
        doc.reference.hash,
        signer.address(),
        out.display()
    );
    Ok(())
}

fn policy_verify(path: &str, audit: &str) -> Result<()> {
    if !Path::new(audit).exists() {
        return Err(format!("{audit} does not exist").into());
    }
    let text = std::fs::read_to_string(path)?;
    let report = policy::verify_audit(&text, Path::new(audit))?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    if report.mismatches.is_empty() {
        println!("ok: {} decisions follow from this policy", report.checked);
        Ok(())
    } else {
        Err(format!("{} of {} decisions do not follow from this policy", report.mismatches.len(), report.checked)
            .into())
    }
}

fn policy_migrate(old: &str, new: &str, out: &str) -> Result<()> {
    for target in [new, out] {
        if Path::new(target).exists() {
            return Err(format!("{target} exists; pick a new path").into());
        }
    }
    let (config, policy) = policy::migrate(&std::fs::read_to_string(old)?, out)?;
    std::fs::write(new, config)?;
    std::fs::write(out, policy)?;
    println!("wrote {new} and {out}. Check policy_signers in {new}, then sign:\n  keyshare-mcp policy-hash {out}");
    Ok(())
}
