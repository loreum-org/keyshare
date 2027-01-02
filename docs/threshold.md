# Threshold signing (2-of-2)

A bot's wallet can use a threshold key instead of a single private key. Key generation makes two **shares** of one Ethereum address. Neither share can sign alone, and the full private key is never put together, not even during key generation.

- **Share 1** is the bot's. The connector holds it.
- **Share 2** is the **co-signer's**. The co-signer is the owner, or a policy service the owner runs.

Every signature takes both. The co-signer is sent the whole request (the transaction, message or EIP-712 data), never just a hash. It computes the hash itself, checks the request against its own copy of the signed policy and its own spend total, and only then does its half of the signing. If either side says no, there is no signature.

## Making the key

**On two machines (recommended).** Each side makes and keeps its own share, so share 2 is never on the bot server, not even at setup. Set up the co-signer's `cosigner.toml` and the bot's `[bots.<bot>.threshold]` section with `cosigner_url` as in the next section, then:

```sh
# co-signer machine: waits for the bot server, writes `share` from cosigner.toml, exits
keyshare-mcp cosigner-keygen cosigner.toml

# bot server: runs key generation with it and writes `share` from the bot's config
FILLTAPE_COSIGNER_TOKEN=… keyshare-mcp threshold-keygen keyshare.toml filltape
```

Both print the same address. Then start `cosigner-serve` on the co-signer and `serve` on the bot server. The two sides exchange three rounds over the same authenticated HTTPS connection signing uses; nothing either side sends is enough to rebuild the other side's share. Neither command overwrites an existing share file. If the bot side fails after the co-signer finished, delete the co-signer's new share and run both again (nothing was funded yet).

**On one machine (testnet).** Both shares in one folder; move share 2 away right after:

```sh
keyshare-mcp threshold-keygen ./keys      # writes keys/share.json and keys/cosigner.share.json
```

It prints the wallet address. A bot has either `key_env` or `threshold`, not both. Nothing changes in the policy file.

There are two ways to run the co-signer.

## Co-signer on its own machine (recommended)

The co-signer runs as its own service, `keyshare-mcp cosigner-serve`, on a different machine from the bot server. The bot server never has share 2.

**1. Co-signer machine.** If you made the key on one machine, copy `keys/cosigner.share.json` there, then delete it from the machine where you made the key (with two-machine key generation it is already there). Also copy the signed policy (`policy.toml` and `policy.toml.sig`). Make a token:

```sh
keyshare-mcp new-token        # token goes to the bot server; credential_sha256 goes below
```

Write `cosigner.toml` (see `cosigner.example.toml`):

```toml
[cosigner]
listen = "0.0.0.0:9090"
state_dir = "./cosigner-state"
spend_anchor = "/mnt/backup-disk/cosigner.anchor.json"   # another disk: a wiped or restored state_dir stops signing
share = "./cosigner.share.json"
bot = "filltape"
client_token_sha256 = "0x…"          # from new-token
policy = "./policy.toml"
policy_signers = ["0xYourOwnerAddress"]
admin_keys = []                       # same owner keys as the bot server
```

```sh
keyshare-mcp cosigner-serve cosigner.toml
```

Put HTTPS in front of it. The bot server refuses a plain `http://` co-signer unless it is on the same machine (localhost).

**2. Bot server.** In the config:

```toml
[bots.filltape.threshold]
share = "./keys/share.json"
cosigner_url = "https://cosigner.example.com"
cosigner_token_env = "FILLTAPE_COSIGNER_TOKEN"   # holds the token from new-token
```

At start the bot server asks the co-signer which address and policy it holds. A different address stops the server. A co-signer that doesn't answer, or holds another policy version, is a warning, and signing is refused until it's fixed.

**Policy updates.** Sign the new version once, then copy `policy.toml` and `.sig` to both machines. Each one checks the owner's signature itself and reloads within a few seconds. Until both have the new version, signing is refused (`POLICY_MISMATCH`). This is safe, just briefly unavailable.

**On Railway** (or any Docker host), run a second service from the same image with these variables: `KEYSHARE_COSIGNER_TOML` (the config above, with `share = "/data/cosigner.share.json"`, `policy = "/data/policy.toml"` and `state_dir = "/data/cosigner-state"`), `KEYSHARE_COSIGNER_SHARE` (the contents of `cosigner.share.json`; written once to the volume with mode 0600) and `KEYSHARE_POLICY` / `KEYSHARE_POLICY_SIG`. Give it its own volume. Remove `KEYSHARE_COSIGNER_SHARE` after the first start, since the share is then on the volume. For two-machine key generation set `KEYSHARE_COSIGNER_KEYGEN=1` instead of `KEYSHARE_COSIGNER_SHARE`: on first start the service waits for the bot server's `threshold-keygen`, writes share 2 to the volume, then serves.

What the co-signer keeps in its `state_dir`: its own spend log (daily totals), audit log (every request and its outcome), policy version record, and a ban marker if it ever catches the bot side cheating. Set `spend_anchor` to a file on another disk: if the state folder is deleted or restored from an old backup, the co-signer refuses to sign (`COUNTER_BEHIND_ANCHOR`) instead of starting its totals over. Wiping the bot server's state doesn't reset anything either, because the co-signer keeps its own totals. Resetting a threshold bot's history takes wiping both machines and the anchor.

## Co-signer inside the bot server (testnet only)

```toml
[bots.filltape.threshold]
share = "./keys/share.json"
cosigner_share = "./keys/cosigner.share.json"
```

The co-signer still does its own policy check and keeps its own spend log (`state/cosigner/<bot>.spend.jsonl`). But both shares are on one machine, so it protects nothing against someone who controls that machine. Use it only to try threshold signing.

## Refreshing shares

```sh
keyshare-mcp threshold-refresh ./keys/share.json ./keys/cosigner.share.json
```

This replaces both shares with new random ones for the **same address**, so no funds move. An old share does not work with a new one, so a share that leaked before the refresh is useless after it. Stop the server first (a running server keeps the old shares in memory), and back up both new files. Then delete or overwrite every old copy of **both** shares, backups included: the two old shares together still sign for the same address. If the second file can't be replaced, the command says so and leaves the new co-signer share next to it as `.new`; move it into place by hand, since a new bot share and an old co-signer share don't combine.

**Backup.** Losing either share loses the wallet. Keep an encrypted copy of each share in a different place. Never keep both copies together, or the backup is the full key.

## Moving an existing bot to a threshold key

There is no way to split an existing private key into shares safely (the key has already existed whole). So:

1. Run `threshold-keygen` to get a new address.
2. Add a new bot (or switch the existing bot's config to `threshold`) and restart.
3. Send the funds from the old address to the new one, then retire the old key.

On testnet this is cheap. The old address's history stays with the old address. Hyperliquid agent approvals (`hl-approve-agent`) still need a single-key bot for now.

## What each party can and can't do

| If this is compromised | It can | It can't |
|---|---|---|
| **Bot host** (connector and share 1), with the co-signer on its own machine | Ask for any signature; skip or lie in its own checks; wipe its own spend log and audit log | Get a signature the co-signer's policy refuses; reset the co-signer's daily total; replay a request id; get a signature for a different hash than the request the co-signer checked |
| **Co-signer** (share 2) | Refuse to sign (the wallet stops); see every request | Sign anything alone; change what the bot asked for |
| **A protocol module** (Hyperliquid, Uniswap) | Build a request for the connector to check | Reach any share: modules can't depend on the signer crate (`tests/boundary.rs`) |
| **Both shares** (in-process co-signer, or both backups stolen) | Everything: it is the full key | |
| **One old share after a refresh** | Nothing | Combine with a new share |

Other limits:

- **Spend counts at the start.** The co-signer uses up the request id and records the spend before the signing rounds run. A request that then fails part-way (a dropped connection, a protocol error) still counts toward the co-signer's daily cap, but not the wallet's, so the co-signer can refuse for its daily limit while the wallet's total looks lower. Its request id can't be reused: retry with a new one. This errs on the safe side.
- **Unfinished sessions** expire after 60 seconds (a late `finish` is refused), and a co-signer keeps at most 64 open.
- **A cheating counterparty is banned.** If the protocol detects the other party misbehaving in a way that could leak key material, the co-signer refuses all further signing. The ban is saved next to its spend log (`<bot>.spend.banned`), so a restart doesn't clear it. Make a new key and move the funds.
- **Where the co-signer's policy comes from.** The co-signer service verifies the owner's signature on its own copy of the policy, against its own `policy_signers`. The in-process co-signer is handed the policy the connector verified.
- **Key generation still happens on one machine.** Share 2 exists on the machine where you run `threshold-keygen` until you move it. Make the key on the co-signer machine, or a clean one, and move `share.json` to the bot server instead.
- **The wallet checks the result.** The connector only returns a signature that recovers to the wallet's address.

## Library

Keyshare uses [`dkls23`](https://crates.io/crates/dkls23) 0.6 by 0xCarbon (MIT or Apache-2.0), an implementation of DKLs23 threshold ECDSA in Rust.

| Option | License | Audit | Why not / why |
|---|---|---|---|
| **0xCarbon `dkls23`** (chosen) | MIT / Apache-2.0 | None public | Permissive license, DKLs23 as designed, full DKG, signing and refresh. Works with our types. |
| Silence Labs `sl-dkls23` | Silence Labs non-commercial license | Trail of Bits | Can't be used in a commercial product without a separate license. |
| `cggmp21` / CGGMP24 (Dfns, LFDT) | MIT / Apache-2.0 | Kudelski | Audited, but a different protocol (more rounds, Paillier keys, slower key generation). A fallback if we need an audited library sooner. |

The chosen library has **no public audit**. Before real money: get it audited (or switch to an audited library), and pin its exact version.

Speed in a release build: key generation about 1 second, each signature about 10 ms (both parties on one machine).

## Trying it on a local chain

`scripts/anvil-threshold-test.sh` runs the whole thing on [Anvil](https://getfoundry.sh) in about ten seconds, with nothing to fund by hand. It signs a policy (a $20 per-send cap, one allowed recipient), makes the key with `cosigner-keygen` and `threshold-keygen` (each side writes only its own share), and starts `cosigner-serve` and `serve` as two processes. Then it funds the threshold address and sends through the bot server as an AI client would. One $5 send lands, signed by both shares. Sends over the cap, exactly at the cap (gas takes it over) and to a stranger are refused. It checks the chain shows the transaction from the threshold address and prints `PASS`.

```sh
cargo build --release -p keyshare-mcp
scripts/anvil-threshold-test.sh      # needs anvil and cast on PATH
```

It uses Anvil's public dev keys and throws everything away in `./anvil-test`.

## What's next

- **Refresh across two machines.** `threshold-refresh` still needs both shares in one place.
- **2-of-3** (bot, co-signer, owner backup) as in the [design](design.md).
