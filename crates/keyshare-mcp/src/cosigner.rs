//! The co-signer as its own service, and the connector's client for it.
//!
//! The co-signer holds share 2 of a threshold bot's key on a different machine from the bot
//! server. It loads the owner-signed policy itself, checks the signature against its own signer
//! list, keeps its own version record, spend log and audit log, and answers two calls per
//! signature over HTTP:
//!
//! - `POST /v1/start` with a [`CoSignRequest`] (the full payload, never a digest). It re-checks
//!   the request and answers with its signing rounds 1 and 2, or a refusal.
//! - `POST /v1/finish` with the bot's round-2 messages. It answers with its final broadcast.
//!
//! `GET /v1/info` returns the address and policy it holds, and `GET /health` is open. Every
//! `/v1` call needs `Authorization: Bearer <token>` (the connector's `cosigner_token_env`). Put
//! HTTPS in front of it; the connector refuses a plain-HTTP co-signer that isn't on loopback.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use alloy::primitives::{Address, B256};
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use keyshare_core::audit::{AuditEntry, AuditEvent, AuditLog};
use keyshare_core::policy_file::{PolicyRef, VersionGate};
use keyshare_core::{PlainPolicy, Refusal, RefusalCode};
use keyshare_signer::threshold::{
    BotKeygen, Broadcast3to4, CoSignRequest, CoSignStarted, CoSigner, CoSignerPolicy, CosignerKeygen, KeyShare,
    KeygenHello, KeygenReply1, KeygenReply2, KeygenReply3, KeygenRound2, KeygenRound3, LocalCoSigner, Secp256k1,
    TransmitPhase2to3,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::auth::token_hash;
use crate::policy::{self, LoadedPolicy, PolicyError, PolicySet};

/// How long the connector waits for one co-signer call.
const CALL_TIMEOUT: Duration = Duration::from_secs(15);
/// How long one key generation round may take, each side (the multiplication setup is slow
/// in debug builds).
const KEYGEN_CALL_TIMEOUT: Duration = Duration::from_secs(120);
/// A key generation session not finished within this long is dropped.
const KEYGEN_TTL: Duration = Duration::from_secs(300);

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CosignerConfig {
    pub cosigner: CosignerSettings,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CosignerSettings {
    pub listen: String,
    /// Spend log, version record, audit log and ban marker. Not shared with the bot server.
    pub state_dir: PathBuf,
    /// Copy of the spend log's head after every write. Put it on another disk: if the state
    /// folder is restored from a backup or deleted, signing stops instead of the daily totals
    /// starting over.
    #[serde(default)]
    pub spend_anchor: Option<PathBuf>,
    /// Share 2 of the bot's key (`cosigner.share.json` from `threshold-keygen`).
    pub share: PathBuf,
    /// The one bot this co-signer serves. Must be a bot in the signed policy.
    pub bot: String,
    /// SHA-256 of the token the connector sends (`keyshare-mcp new-token`).
    pub client_token_sha256: B256,
    /// This co-signer's own copy of the owner-signed policy; `<policy>.sig` next to it.
    pub policy: PathBuf,
    /// Who may sign the policy. Configure it here, independently of the bot server.
    pub policy_signers: Vec<Address>,
    /// Owner keys that may approve held transactions.
    #[serde(default)]
    pub admin_keys: Vec<Address>,
    /// Seconds between checks of the policy file. Default 5; 0 turns reloading off.
    #[serde(default)]
    pub policy_reload_secs: Option<u64>,
}

impl CosignerConfig {
    pub fn load(path: &std::path::Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
        toml::from_str(&text).map_err(|e| format!("parsing {}: {e}", path.display()))
    }
}

/// `GET /v1/info`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CosignerInfo {
    pub bot: String,
    pub address: Address,
    pub policy: Option<PolicyRef>,
}

/// `POST /v1/finish` body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FinishRequest {
    pub sign_id: B256,
    pub round2: Vec<TransmitPhase2to3<Secp256k1>>,
}

/// A running co-signer service: the in-process co-signer plus its own policy loading and audit.
pub struct CosignerService {
    settings: CosignerSettings,
    co: LocalCoSigner,
    audit: Mutex<AuditLog>,
    gate: VersionGate,
    /// Last rejected policy file, so a bad file is logged once.
    last_rejected: Mutex<Option<String>>,
    /// Request id of each signing session between start and finish, so finish is logged under it.
    open_requests: Mutex<std::collections::HashMap<B256, String>>,
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl CosignerService {
    /// Opens the share and state, then loads and applies the signed policy. Fails closed: no
    /// valid policy, no service.
    pub fn open(settings: CosignerSettings) -> Result<Self, String> {
        let dir = &settings.state_dir;
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        if let Some(parent) =
            settings.spend_anchor.as_deref().and_then(|a| a.parent()).filter(|p| !p.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        let share = KeyShare::load(&settings.share).map_err(|e| e.to_string())?;
        let co = LocalCoSigner::new(share, &dir.join("spend.jsonl"), settings.spend_anchor.clone())
            .map_err(|e| e.to_string())?;
        let audit = AuditLog::open(dir.join("audit.jsonl")).map_err(|e| e.to_string())?;
        let gate = VersionGate::new(dir.join("policy.state.json"));
        let service = Self {
            settings,
            co,
            audit: Mutex::new(audit),
            gate,
            last_rejected: Mutex::new(None),
            open_requests: Mutex::default(),
        };
        let loaded = service.load_policy().map_err(|e| format!("policy {}: {e}", service.settings.policy.display()))?;
        service.apply(loaded)?;
        Ok(service)
    }

    pub fn address(&self) -> Address {
        self.co.address()
    }

    pub fn info(&self) -> CosignerInfo {
        CosignerInfo { bot: self.settings.bot.clone(), address: self.co.address(), policy: self.co.policy_ref() }
    }

    fn log(&self, request_id: &str, event: AuditEvent, detail: serde_json::Value) {
        let entry = AuditEntry {
            at: now(),
            request_id: request_id.to_string(),
            caller: self.settings.bot.clone(),
            event,
            detail,
            policy: self.co.policy_ref(),
        };
        let mut audit = self.audit.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(e) = audit.append(&entry) {
            eprintln!("warning: co-signer audit log write failed: {e}");
        }
    }

    /// Reads and verifies the policy file with this co-signer's own signer list.
    fn load_policy(&self) -> Result<LoadedPolicy, PolicyError> {
        let path = &self.settings.policy;
        let doc = policy::read_doc(path)?;
        let sig = match std::fs::read_to_string(policy::sig_path(path)) {
            Ok(s) => Some(s),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(PolicyError::Read(policy::sig_path(path), e)),
        };
        let signer = doc.verify(sig.as_deref(), &self.settings.policy_signers)?;
        let set = PolicySet::from_doc(&doc).map_err(PolicyError::Invalid)?;
        if !set.bots.contains_key(&self.settings.bot) {
            return Err(PolicyError::Invalid(format!("policy has no bot {}", self.settings.bot)));
        }
        set.price_table().map_err(PolicyError::Invalid)?;
        Ok(LoadedPolicy { reference: doc.reference, signer, set })
    }

    /// Checks the version record, records it, then puts the policy in force.
    fn apply(&self, loaded: LoadedPolicy) -> Result<PolicyRef, String> {
        let bot = &self.settings.bot;
        let rules = loaded.set.bots.get(bot).ok_or_else(|| format!("policy has no bot {bot}"))?;
        let policy = CoSignerPolicy {
            bot: bot.clone(),
            policy: loaded.reference,
            engine: Box::new(PlainPolicy { own_address: Some(self.co.address()), ..rules.core.clone() }),
            prices: Box::new(loaded.set.price_table()?),
            admins: self.settings.admin_keys.clone(),
        };
        self.gate.check(&loaded.reference).map_err(|e| e.to_string())?;
        self.gate.record(&loaded.reference).map_err(|e| e.to_string())?;
        self.co.set_policy(policy);
        let r = loaded.reference;
        self.log(
            "policy",
            AuditEvent::PolicyLoaded,
            json!({ "version": r.version, "hash": r.hash, "signed_by": loaded.signer }),
        );
        *self.last_rejected.lock().unwrap_or_else(|e| e.into_inner()) = None;
        Ok(r)
    }

    /// Loads the policy file if it changed. A refused file is logged once; the policy in force stays.
    pub fn reload(&self) -> Option<Result<PolicyRef, String>> {
        let on_disk = policy::read_doc(&self.settings.policy).map(|d| d.reference);
        if let (Some(cur), Ok(disk)) = (self.co.policy_ref(), &on_disk)
            && cur == *disk
        {
            return None;
        }
        let result = self.load_policy().map_err(|e| e.to_string()).and_then(|l| self.apply(l));
        if let Err(why) = &result {
            let key = format!("{:?}:{why}", on_disk.as_ref().ok());
            let mut last = self.last_rejected.lock().unwrap_or_else(|e| e.into_inner());
            if last.as_deref() != Some(&key) {
                self.log("policy", AuditEvent::PolicyRejected, json!({ "reason": why }));
                *last = Some(key);
            } else {
                return None;
            }
        }
        Some(result)
    }

    /// Runs the co-signer's check and rounds 1–2, and logs the request and its outcome.
    pub fn start(&self, req: CoSignRequest) -> Result<CoSignStarted, Refusal> {
        let request_id = req.request_id.clone();
        self.log(
            &request_id,
            AuditEvent::Requested,
            json!({ "caller": req.caller, "payload": req.payload, "policy": req.policy, "owner_approved": req.owner_approval.is_some(), "sign_id": req.sign_id }),
        );
        let sign_id = req.sign_id;
        let out = self.co.start(req);
        match &out {
            // Signed is logged at finish, once the signature can actually be completed.
            Ok(_) => {
                let mut open = self.open_requests.lock().unwrap_or_else(|e| e.into_inner());
                // Sessions the co-signer has already dropped (expired or finished) leave stale
                // entries only if finish never came; keep the map bounded.
                if open.len() >= 256 {
                    open.clear();
                }
                open.insert(sign_id, request_id);
            }
            Err(r) => self.log(&request_id, AuditEvent::Refused, json!(r)),
        }
        out
    }

    pub fn finish(&self, req: FinishRequest) -> Result<Broadcast3to4<Secp256k1>, Refusal> {
        let request_id = self.open_requests.lock().unwrap_or_else(|e| e.into_inner()).remove(&req.sign_id);
        let out = self.co.finish(req.sign_id, req.round2);
        let id = request_id.unwrap_or_else(|| req.sign_id.to_string());
        match &out {
            Ok(_) => self.log(&id, AuditEvent::Signed, json!({ "sign_id": req.sign_id })),
            Err(r) => {
                self.log(&id, AuditEvent::Refused, json!({ "stage": "finish", "sign_id": req.sign_id, "refusal": r }))
            }
        }
        out
    }

    pub fn reload_secs(&self) -> u64 {
        self.settings.policy_reload_secs.unwrap_or(5)
    }

    pub fn listen(&self) -> &str {
        &self.settings.listen
    }
}

fn refused(r: Refusal) -> Response {
    (StatusCode::FORBIDDEN, Json(r)).into_response()
}

fn bearer_matches(req: &Request, expected: B256) -> bool {
    req.headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .is_some_and(|t| token_hash(t) == expected)
}

fn unauthorized() -> Response {
    (StatusCode::UNAUTHORIZED, "missing or unknown co-signer credential").into_response()
}

async fn require_client(State(svc): State<Arc<CosignerService>>, req: Request, next: Next) -> Response {
    if !bearer_matches(&req, svc.settings.client_token_sha256) {
        return unauthorized();
    }
    next.run(req).await
}

async fn info(State(svc): State<Arc<CosignerService>>) -> Json<CosignerInfo> {
    Json(svc.info())
}

async fn start(State(svc): State<Arc<CosignerService>>, Json(req): Json<CoSignRequest>) -> Response {
    match tokio::task::spawn_blocking(move || svc.start(req)).await {
        Ok(Ok(started)) => Json(started).into_response(),
        Ok(Err(r)) => refused(r),
        Err(e) => refused(Refusal::new(RefusalCode::Internal, e.to_string())),
    }
}

async fn finish(State(svc): State<Arc<CosignerService>>, Json(req): Json<FinishRequest>) -> Response {
    match tokio::task::spawn_blocking(move || svc.finish(req)).await {
        Ok(Ok(b)) => Json(b).into_response(),
        Ok(Err(r)) => refused(r),
        Err(e) => refused(Refusal::new(RefusalCode::Internal, e.to_string())),
    }
}

/// The co-signer's HTTP app.
pub fn app(svc: Arc<CosignerService>) -> Router {
    let v1 = Router::new()
        .route("/v1/info", get(info))
        .route("/v1/start", post(start))
        .route("/v1/finish", post(finish))
        .route_layer(axum::middleware::from_fn_with_state(svc.clone(), require_client));
    Router::new().route("/health", get(|| async { "ok" })).merge(v1).with_state(svc)
}

/// Polls the co-signer's policy file and loads a newly signed version without a restart.
pub fn spawn_reload(svc: Arc<CosignerService>) -> Option<tokio::task::JoinHandle<()>> {
    let secs = svc.reload_secs();
    if secs == 0 {
        return None;
    }
    Some(tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(secs));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let s = svc.clone();
            match tokio::task::spawn_blocking(move || s.reload()).await {
                Ok(Some(Ok(p))) => eprintln!("policy version {} loaded ({})", p.version, p.hash),
                Ok(Some(Err(why))) => eprintln!("policy file refused, keeping the current policy: {why}"),
                _ => {}
            }
        }
    }))
}

/// Key generation on the co-signer's machine (`keyshare-mcp cosigner-keygen`): answers one
/// bot's three key generation rounds, writes share 2 to the configured `share` path, and is
/// done. Share 2 never leaves this machine, and share 1 never reaches it.
///
/// One session at a time; a session idle past five minutes is dropped. It refuses to start if
/// the share file already exists, so it can't replace a key that may hold funds.
pub struct KeygenService {
    share_path: PathBuf,
    token_sha256: B256,
    session: Mutex<Option<(CosignerKeygen, std::time::Instant)>>,
    done: tokio::sync::watch::Sender<Option<Address>>,
}

/// A key generation call that failed: 400 for a bad message, 409 while another session runs.
fn keygen_error(status: StatusCode, why: impl std::fmt::Display) -> Box<Response> {
    Box::new((status, why.to_string()).into_response())
}

impl KeygenService {
    pub fn open(settings: &CosignerSettings) -> Result<Self, String> {
        if settings.share.exists() {
            return Err(format!(
                "{} already exists; key generation never replaces a share. Move it away only if its address holds nothing",
                settings.share.display()
            ));
        }
        if let Some(dir) = settings.share.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let (done, _) = tokio::sync::watch::channel(None);
        Ok(Self {
            share_path: settings.share.clone(),
            token_sha256: settings.client_token_sha256,
            session: Mutex::new(None),
            done,
        })
    }

    /// Resolves with the new address once key generation has finished and the share is saved.
    pub async fn finished(&self) -> Address {
        let mut rx = self.done.subscribe();
        loop {
            if let Some(a) = *rx.borrow_and_update() {
                return a;
            }
            if rx.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }

    fn hello(&self, msg: KeygenHello) -> Result<KeygenReply1, Box<Response>> {
        if self.done.borrow().is_some() {
            return Err(keygen_error(StatusCode::CONFLICT, "key generation already finished"));
        }
        let mut slot = self.session.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, started)) = slot.as_ref()
            && started.elapsed() < KEYGEN_TTL
        {
            return Err(keygen_error(
                StatusCode::CONFLICT,
                "another key generation is running; try again in 5 minutes",
            ));
        }
        let (co, reply) = CosignerKeygen::hello(msg).map_err(|e| keygen_error(StatusCode::BAD_REQUEST, e))?;
        *slot = Some((co, std::time::Instant::now()));
        Ok(reply)
    }

    fn with_session<T>(
        &self,
        id: B256,
        f: impl FnOnce(&mut Option<(CosignerKeygen, std::time::Instant)>) -> Result<T, Box<Response>>,
    ) -> Result<T, Box<Response>> {
        let mut slot = self.session.lock().unwrap_or_else(|e| e.into_inner());
        match slot.as_ref() {
            Some((co, started)) if co.session_id() == id && started.elapsed() < KEYGEN_TTL => f(&mut slot),
            _ => {
                Err(keygen_error(StatusCode::BAD_REQUEST, "no such key generation session (expired or never started)"))
            }
        }
    }

    fn round2(&self, msg: KeygenRound2) -> Result<KeygenReply2, Box<Response>> {
        self.with_session(msg.session_id(), |slot| {
            let (co, _) = slot.as_mut().ok_or_else(|| keygen_error(StatusCode::BAD_REQUEST, "no session"))?;
            co.round2(msg).map_err(|e| keygen_error(StatusCode::BAD_REQUEST, e))
        })
    }

    fn finish(&self, msg: KeygenRound3) -> Result<KeygenReply3, Box<Response>> {
        self.with_session(msg.session_id(), |slot| {
            // A failed last round ends the session: the bot starts over.
            let (co, _) = slot.take().ok_or_else(|| keygen_error(StatusCode::BAD_REQUEST, "no session"))?;
            let (share, reply) = co.finish(msg).map_err(|e| keygen_error(StatusCode::BAD_REQUEST, e))?;
            share.save_new(&self.share_path).map_err(|e| keygen_error(StatusCode::INTERNAL_SERVER_ERROR, e))?;
            self.done.send_replace(Some(share.address()));
            Ok(reply)
        })
    }
}

async fn require_keygen_client(State(svc): State<Arc<KeygenService>>, req: Request, next: Next) -> Response {
    if !bearer_matches(&req, svc.token_sha256) {
        return unauthorized();
    }
    next.run(req).await
}

async fn run_keygen<T: Serialize + Send + 'static>(
    svc: Arc<KeygenService>,
    f: impl FnOnce(&KeygenService) -> Result<T, Box<Response>> + Send + 'static,
) -> Response {
    match tokio::task::spawn_blocking(move || f(&svc)).await {
        Ok(Ok(body)) => Json(body).into_response(),
        Ok(Err(resp)) => *resp,
        Err(e) => *keygen_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

/// The key generation HTTP app: `POST /v1/keygen/hello`, `/v1/keygen/round2` and
/// `/v1/keygen/finish`, behind the same bearer token as the co-signer service.
pub fn keygen_app(svc: Arc<KeygenService>) -> Router {
    let v1 = Router::new()
        .route(
            "/v1/keygen/hello",
            post(|State(s): State<Arc<KeygenService>>, Json(m): Json<KeygenHello>| run_keygen(s, move |s| s.hello(m))),
        )
        .route(
            "/v1/keygen/round2",
            post(|State(s): State<Arc<KeygenService>>, Json(m): Json<KeygenRound2>| {
                run_keygen(s, move |s| s.round2(m))
            }),
        )
        .route(
            "/v1/keygen/finish",
            post(|State(s): State<Arc<KeygenService>>, Json(m): Json<KeygenRound3>| {
                run_keygen(s, move |s| s.finish(m))
            }),
        )
        .route_layer(axum::middleware::from_fn_with_state(svc.clone(), require_keygen_client));
    Router::new().route("/health", get(|| async { "ok" })).merge(v1).with_state(svc)
}

/// The bot's side of two-machine key generation: runs the three rounds against a co-signer
/// running `cosigner-keygen` and returns share 1. The caller saves it.
pub async fn remote_keygen(url: &str, token: &str) -> Result<KeyShare, String> {
    let mut base = check_url(url)?;
    if !base.path().ends_with('/') {
        base.set_path(&format!("{}/", base.path()));
    }
    let client = reqwest::Client::builder()
        .timeout(KEYGEN_CALL_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())?;
    async fn post<B: Serialize, T: for<'de> Deserialize<'de>>(
        client: &reqwest::Client,
        base: &reqwest::Url,
        token: &str,
        path: &str,
        body: &B,
    ) -> Result<T, String> {
        let url = base.join(path).map_err(|e| e.to_string())?;
        let resp = client
            .post(url)
            .bearer_auth(token)
            .json(body)
            .send()
            .await
            .map_err(|e| format!("co-signer unreachable: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("co-signer said {status}: {}", text.trim()));
        }
        resp.json::<T>().await.map_err(|e| format!("co-signer reply: {e}"))
    }
    let (bot, hello) = BotKeygen::start();
    let bot = Arc::new(Mutex::new(Some(bot)));
    let r1: KeygenReply1 = post(&client, &base, token, "v1/keygen/hello", &hello).await?;
    let b = bot.clone();
    let round2 = tokio::task::spawn_blocking(move || {
        b.lock().unwrap_or_else(|e| e.into_inner()).as_mut().ok_or("no session")?.round2(r1).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())??;
    let r2: KeygenReply2 = post(&client, &base, token, "v1/keygen/round2", &round2).await?;
    let b = bot.clone();
    let round3 = tokio::task::spawn_blocking(move || {
        b.lock().unwrap_or_else(|e| e.into_inner()).as_mut().ok_or("no session")?.round3(r2).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())??;
    let r3: KeygenReply3 = post(&client, &base, token, "v1/keygen/finish", &round3).await?;
    let b = bot.lock().unwrap_or_else(|e| e.into_inner()).take().ok_or("no session")?;
    tokio::task::spawn_blocking(move || b.finish(r3).map_err(|e| e.to_string())).await.map_err(|e| e.to_string())?
}

/// Refuses a co-signer URL that would send signing traffic in the clear to another machine.
pub fn check_url(raw: &str) -> Result<reqwest::Url, String> {
    let url = reqwest::Url::parse(raw).map_err(|e| format!("cosigner_url {raw:?}: {e}"))?;
    let loopback = matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
    match url.scheme() {
        "https" => Ok(url),
        "http" if loopback => Ok(url),
        _ => Err(format!("cosigner_url {raw:?} must be https (plain http only to localhost)")),
    }
}

/// The connector's side: a [`CoSigner`] that calls a co-signer service over HTTP.
///
/// [`CoSigner`] is synchronous (the wallet signs on a blocking thread), so each call runs the
/// request on a short-lived thread driven by the connector's Tokio runtime. That works from any
/// caller, inside the runtime or not.
pub struct RemoteCoSigner {
    base: reqwest::Url,
    token: String,
    client: reqwest::Client,
    runtime: tokio::runtime::Handle,
}

fn unavailable(why: impl std::fmt::Display) -> Refusal {
    Refusal::new(RefusalCode::ThresholdUnavailable, format!("co-signer unreachable: {why}"))
}

impl RemoteCoSigner {
    /// Must be called inside the connector's Tokio runtime.
    pub fn new(url: &str, token: String) -> Result<Self, String> {
        let mut base = check_url(url)?;
        if !base.path().ends_with('/') {
            base.set_path(&format!("{}/", base.path()));
        }
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| "co-signer client needs a Tokio runtime")?;
        // Never follow a redirect: signing traffic goes only to the configured URL.
        let client = reqwest::Client::builder()
            .timeout(CALL_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self { base, token, client, runtime })
    }

    fn url(&self, path: &str) -> Result<reqwest::Url, Refusal> {
        self.base.join(path).map_err(|e| Refusal::new(RefusalCode::Internal, e.to_string()))
    }

    async fn call<B: Serialize, T: for<'de> Deserialize<'de>>(
        client: reqwest::Client,
        url: reqwest::Url,
        token: String,
        body: Option<B>,
    ) -> Result<T, Refusal> {
        let req = match &body {
            Some(b) => client.post(url).json(b),
            None => client.get(url),
        };
        let resp = req.bearer_auth(token).send().await.map_err(unavailable)?;
        let status = resp.status();
        if status == StatusCode::FORBIDDEN {
            return Err(resp.json::<Refusal>().await.map_err(unavailable)?);
        }
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(unavailable(format!("{status}: {}", text.trim())));
        }
        resp.json::<T>().await.map_err(unavailable)
    }

    fn blocking<B: Serialize + Send + 'static, T: for<'de> Deserialize<'de> + Send + 'static>(
        &self,
        path: &str,
        body: Option<B>,
    ) -> Result<T, Refusal> {
        let fut = Self::call::<B, T>(self.client.clone(), self.url(path)?, self.token.clone(), body);
        let rt = self.runtime.clone();
        std::thread::scope(|s| s.spawn(move || rt.block_on(fut)).join())
            .unwrap_or_else(|_| Err(Refusal::new(RefusalCode::Internal, "co-signer call panicked")))
    }

    /// The co-signer's address and policy, for a startup check.
    pub async fn info(&self) -> Result<CosignerInfo, Refusal> {
        Self::call::<(), CosignerInfo>(self.client.clone(), self.url("v1/info")?, self.token.clone(), None).await
    }
}

impl CoSigner for RemoteCoSigner {
    fn start(&self, request: CoSignRequest) -> Result<CoSignStarted, Refusal> {
        self.blocking("v1/start", Some(request))
    }

    fn finish(
        &self,
        sign_id: B256,
        round2: Vec<TransmitPhase2to3<Secp256k1>>,
    ) -> Result<Broadcast3to4<Secp256k1>, Refusal> {
        self.blocking("v1/finish", Some(FinishRequest { sign_id, round2 }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_config_parses() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../cosigner.example.toml");
        let config = CosignerConfig::load(&path).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(config.cosigner.bot, "filltape");
    }
}
