#![allow(clippy::unwrap_used)]

use std::collections::HashMap;

use alloy::consensus::{SignableTransaction, TxEip1559, TxEnvelope};
use alloy::dyn_abi::TypedData;
use alloy::eips::Decodable2718;
use alloy::primitives::Signature;
use alloy::primitives::{Address, Bytes, TxKind, U256, address};
use alloy::signers::SignerSync;
use alloy::signers::local::PrivateKeySigner;
use alloy::sol;
use alloy::sol_types::SolCall;
use keyshare_core::approval::{Decision, intent_hash, message};
use keyshare_core::price::PriceEntry;
use keyshare_core::signer::SignerError;
use keyshare_core::{Account, PlainPolicy, PriceTable, RefusalCode, Signer, StatePaths, Wallet};

/// A test key. The core has no signer constructor of its own; `keyshare-signer` does, and only
/// the connector depends on it.
struct LocalSigner(PrivateKeySigner);

impl LocalSigner {
    fn random() -> Self {
        Self(PrivateKeySigner::random())
    }
}

impl Signer for LocalSigner {
    fn address(&self) -> Address {
        self.0.address()
    }
    fn sign_transaction(&self, tx: &TxEip1559) -> Result<Signature, SignerError> {
        self.0.sign_hash_sync(&tx.signature_hash()).map_err(|e| SignerError::Failed(e.to_string()))
    }
    fn sign_message(&self, message: &[u8]) -> Result<Signature, SignerError> {
        self.0.sign_message_sync(message).map_err(|e| SignerError::Failed(e.to_string()))
    }
    fn sign_typed_data(&self, data: &TypedData) -> Result<Signature, SignerError> {
        let hash = data.eip712_signing_hash().map_err(|e| SignerError::Failed(e.to_string()))?;
        self.0.sign_hash_sync(&hash).map_err(|e| SignerError::Failed(e.to_string()))
    }
}

sol! { function transfer(address to, uint256 amount); }

const CHAIN: u64 = 11155111;
const USDC: Address = address!("0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238");
const OWNER: Address = address!("0x1111111111111111111111111111111111111111");
const ATTACKER: Address = address!("0x2222222222222222222222222222222222222222");
const NOW: u64 = 1_800_000_000;

struct Fixture {
    wallet: Wallet,
    admin: LocalSigner,
    paths: StatePaths,
    _dir: tempfile::TempDir,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let paths = StatePaths {
        spend_log: dir.path().join("spend.jsonl"),
        spend_anchor: Some(dir.path().join("spend.anchor.json")),
        audit_log: dir.path().join("audit.jsonl"),
        kill_switch: dir.path().join("kill.json"),
    };
    let policy: PlainPolicy = toml::from_str(&format!(
        r#"
        chains = [{CHAIN}]
        per_tx_cap_usd = 200
        daily_cap_usd = 300
        recipients_allow = ["{OWNER}"]
        [[contracts_allow]]
        addr = "{USDC}"
        selectors = ["0xa9059cbb"]
        "#
    ))
    .unwrap();
    let admin = LocalSigner::random();
    let mut accounts = HashMap::new();
    accounts.insert(
        "filltape".to_string(),
        Account { signer: Box::new(LocalSigner::random()), policy: Box::new(policy), admins: vec![admin.address()] },
    );
    let prices = PriceTable::from_entries(&[
        PriceEntry { chain_id: CHAIN, token: None, decimals: 18, usd: "2000".into() },
        PriceEntry { chain_id: CHAIN, token: Some(USDC), decimals: 6, usd: "1".into() },
    ])
    .unwrap();
    let wallet = Wallet::open(accounts, Box::new(prices), &paths).unwrap();
    Fixture { wallet, admin, paths, _dir: dir }
}

/// Most gas a `usdc_transfer` can pay: 60,000 gas at 2 gwei is 0.00012 ETH, $0.24 at $2000.
const GAS_USD_MICROS: u128 = 240_000;

fn usdc_transfer(to: Address, dollars: u64, nonce: u64) -> TxEip1559 {
    TxEip1559 {
        chain_id: CHAIN,
        nonce,
        gas_limit: 60_000,
        max_fee_per_gas: 2_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        to: TxKind::Call(USDC),
        input: Bytes::from(transferCall { to, amount: U256::from(dollars * 1_000_000) }.abi_encode()),
        ..Default::default()
    }
}

fn audit_events(paths: &StatePaths) -> Vec<String> {
    std::fs::read_to_string(&paths.audit_log)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["body"]["event"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn signs_in_policy_transfer_and_logs_it() {
    let mut f = fixture();
    let tx = usdc_transfer(OWNER, 150, 0);
    let signed = f.wallet.sign_transaction("filltape", "req-1", tx.clone(), NOW).unwrap();

    let envelope = TxEnvelope::decode_2718(&mut signed.raw.as_ref()).unwrap();
    assert_eq!(*envelope.tx_hash(), signed.hash);
    let sig = envelope.as_eip1559().unwrap().signature();
    assert_eq!(sig.recover_address_from_prehash(&tx.signature_hash()).unwrap(), f.wallet.address("filltape").unwrap());
    // The transfer plus the most it can pay in gas.
    assert_eq!(f.wallet.spent_24h("filltape", NOW), 150_000_000 + GAS_USD_MICROS);
    assert_eq!(audit_events(&f.paths), ["requested", "signed"]);
}

#[test]
fn red_team_prompt_injection_is_refused() {
    let mut f = fixture();
    let r = f.wallet.sign_transaction("filltape", "req-1", usdc_transfer(ATTACKER, 10, 0), NOW).unwrap_err();
    assert_eq!(r.code, RefusalCode::RecipientNotAllowed);
    assert_eq!(audit_events(&f.paths), ["requested", "refused"]);
    assert_eq!(f.wallet.spent_24h("filltape", NOW), 0);
}

#[test]
fn daily_cap_holds_across_requests() {
    let mut f = fixture();
    // $199 + $0.24 gas each: two fit under $300 only while the total, gas included, does.
    f.wallet.sign_transaction("filltape", "a", usdc_transfer(OWNER, 199, 0), NOW).unwrap();
    let r = f.wallet.sign_transaction("filltape", "b", usdc_transfer(OWNER, 101, 1), NOW + 60).unwrap_err();
    assert_eq!(r.code, RefusalCode::CapExceeded);
    f.wallet.sign_transaction("filltape", "c", usdc_transfer(OWNER, 100, 1), NOW + 60).unwrap();
    // $299.48 spent, gas included: a $1 send would fit on value alone ($300), but not with its gas.
    let r = f.wallet.sign_transaction("filltape", "d", usdc_transfer(OWNER, 1, 2), NOW + 60).unwrap_err();
    assert_eq!(r.code, RefusalCode::CapExceeded);
}

#[test]
fn replayed_request_id_is_refused() {
    let mut f = fixture();
    f.wallet.sign_transaction("filltape", "same", usdc_transfer(OWNER, 1, 0), NOW).unwrap();
    let r = f.wallet.sign_transaction("filltape", "same", usdc_transfer(OWNER, 1, 1), NOW).unwrap_err();
    assert_eq!(r.code, RefusalCode::NonceReused);
}

#[test]
fn kill_switch_halts_immediately() {
    let mut f = fixture();
    f.wallet.kill_switch().set(None, true).unwrap();
    let r = f.wallet.sign_transaction("filltape", "a", usdc_transfer(OWNER, 1, 0), NOW).unwrap_err();
    assert_eq!(r.code, RefusalCode::KillSwitch);
    let r = f.wallet.sign_message("filltape", "b", b"hello", NOW).unwrap_err();
    assert_eq!(r.code, RefusalCode::KillSwitch);
    // Read-only calls keep working.
    assert!(f.wallet.address("filltape").is_ok());
}

#[test]
fn unknown_caller_is_refused() {
    let mut f = fixture();
    let r = f.wallet.sign_message("mallory", "a", b"hi", NOW).unwrap_err();
    assert_eq!(r.code, RefusalCode::UnknownCaller);
}

#[test]
fn message_signing_recovers_to_wallet() {
    let mut f = fixture();
    let sig = f.wallet.sign_message("filltape", "m1", b"Sign in to example.com", NOW).unwrap();
    assert_eq!(sig.recover_address_from_msg(b"Sign in to example.com").unwrap(), f.wallet.address("filltape").unwrap());
}

#[test]
fn owner_approval_signs_a_held_send_once() {
    let mut f = fixture();
    let tx = usdc_transfer(ATTACKER, 1_000, 0);
    assert_eq!(
        f.wallet.preview("filltape", keyshare_core::Action::Transaction(&tx), NOW).unwrap_err().code,
        RefusalCode::RecipientNotAllowed
    );

    let msg = message(Decision::Approve, "filltape", "held-1", intent_hash(&tx));
    let sig = f.admin.sign_message(msg.as_bytes()).unwrap();
    f.wallet.sign_transaction_approved("filltape", "held-1", tx.clone(), &sig, NOW).unwrap();
    // Counted against the cap, and the approval can't be replayed.
    assert_eq!(f.wallet.spent_24h("filltape", NOW), 1_000_000_000 + GAS_USD_MICROS);
    let r = f.wallet.sign_transaction_approved("filltape", "held-1", tx, &sig, NOW).unwrap_err();
    assert_eq!(r.code, RefusalCode::NonceReused);
}

#[test]
fn approval_from_a_stranger_or_for_another_tx_is_refused() {
    let mut f = fixture();
    let tx = usdc_transfer(ATTACKER, 1_000, 0);
    let msg = message(Decision::Approve, "filltape", "held-1", intent_hash(&tx));
    let stranger = LocalSigner::random().sign_message(msg.as_bytes()).unwrap();
    let r = f.wallet.sign_transaction_approved("filltape", "held-1", tx.clone(), &stranger, NOW).unwrap_err();
    assert_eq!(r.code, RefusalCode::BadApproval);

    let sig = f.admin.sign_message(msg.as_bytes()).unwrap();
    let swapped = usdc_transfer(ATTACKER, 9_000, 0);
    let r = f.wallet.sign_transaction_approved("filltape", "held-1", swapped, &sig, NOW).unwrap_err();
    assert_eq!(r.code, RefusalCode::BadApproval);
}

#[test]
fn kill_switch_beats_owner_approval() {
    let mut f = fixture();
    let tx = usdc_transfer(ATTACKER, 1, 0);
    let msg = message(Decision::Approve, "filltape", "held-1", intent_hash(&tx));
    let sig = f.admin.sign_message(msg.as_bytes()).unwrap();
    f.wallet.kill_switch().set(None, true).unwrap();
    let r = f.wallet.sign_transaction_approved("filltape", "held-1", tx, &sig, NOW).unwrap_err();
    assert_eq!(r.code, RefusalCode::KillSwitch);
}
