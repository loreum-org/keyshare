#!/bin/sh
# Local end-to-end test of a threshold wallet on Anvil: bot server + separate co-signer.
# Run from the keyshare repo root after `cargo build --release -p keyshare-mcp`, on a build
# that has the separate co-signer (PR #31 or later).
# Needs Foundry (anvil, cast) on PATH. Everything goes in ./anvil-test and is thrown away.
set -eu
BIN=${KEYSHARE_BIN:-$PWD/target/release/keyshare-mcp}
W=${KEYSHARE_TEST_DIR:-$PWD/anvil-test}
rm -rf "$W"; mkdir -p "$W/bot" "$W/co"; cd "$W"

# Anvil's well-known dev accounts (public test keys, never use them for real funds).
FUNDER_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
OWNER_KEY=0x2a871d0798f97d79848a013d4936a73bf4cc922c825d33c1cf7073dff6d409c6   # account 9
RECIPIENT=0x000000000000000000000000000000000000bEEF                           # empty address
RPC=http://127.0.0.1:8545
CHAIN=31337

anvil --silent > anvil.log 2>&1 & PIDS=$!
trap 'kill $PIDS 2>/dev/null || true' EXIT
sleep 2

# 1. Signed policy, one copy per side.
cat > bot/policy.toml <<EOF
version = 1
[[prices]]
chain_id = $CHAIN
decimals = 18
usd = "2500"
[bots.tss.core]
chains = [$CHAIN]
per_tx_cap_usd = 20
daily_cap_usd = 50
recipients_allow = ["$RECIPIENT"]
EOF
export OWNER_KEY
"$BIN" policy-sign bot/policy.toml OWNER_KEY > /dev/null
OWNER=$(cast wallet address "$OWNER_KEY")
cp bot/policy.toml bot/policy.toml.sig co/

# 2. Tokens: one for the AI client -> bot server, one for bot server -> co-signer.
BOT_TOKEN=$("$BIN" new-token | awk '/^token:/ {print $2}')
BOT_HASH=0x$(printf %s "$BOT_TOKEN" | sha256sum | cut -d' ' -f1)
CO_TOKEN=$("$BIN" new-token | awk '/^token:/ {print $2}')
CO_HASH=0x$(printf %s "$CO_TOKEN" | sha256sum | cut -d' ' -f1)

# 3. Configs.
cat > co/cosigner.toml <<EOF
[cosigner]
listen = "127.0.0.1:9090"
state_dir = "$W/co/state"
spend_anchor = "$W/co-anchor/spend.anchor.json"
share = "$W/co/cosigner.share.json"
bot = "tss"
client_token_sha256 = "$CO_HASH"
policy = "$W/co/policy.toml"
policy_signers = ["$OWNER"]
EOF

cat > bot/keyshare.toml <<EOF
[server]
listen = "127.0.0.1:8080"
state_dir = "$W/bot/state"
policy = "$W/bot/policy.toml"
policy_signers = ["$OWNER"]
[[chains]]
id = $CHAIN
rpc_url = "$RPC"
[bots.tss]
credential_sha256 = "$BOT_HASH"
[bots.tss.threshold]
share = "$W/bot/share.json"
cosigner_url = "http://127.0.0.1:9090"
cosigner_token_env = "COSIGNER_TOKEN"
EOF

# 4. Key, made by both sides together: each writes only its own share (two-machine key
# generation, here on one host). KEYSHARE_ONE_MACHINE_KEYGEN=1 uses the one-machine command.
if [ "${KEYSHARE_ONE_MACHINE_KEYGEN:-}" = 1 ]; then
  "$BIN" threshold-keygen "$W/bot" > keygen.txt
  mv bot/cosigner.share.json co/
else
  "$BIN" cosigner-keygen co/cosigner.toml > co-keygen.log 2>&1 & KG=$!
  sleep 1
  COSIGNER_TOKEN=$CO_TOKEN "$BIN" threshold-keygen bot/keyshare.toml tss > keygen.txt
  wait $KG
fi
ADDR=$(awk '/^address:/ {print $2}' keygen.txt)
echo "threshold address: $ADDR"
[ ! -f bot/cosigner.share.json ] && echo "bot folder holds only share 1"

# 5. Start the co-signer, then the bot server.
"$BIN" cosigner-serve co/cosigner.toml > co.log 2>&1 & PIDS="$PIDS $!"
sleep 1
COSIGNER_TOKEN=$CO_TOKEN "$BIN" serve bot/keyshare.toml > bot.log 2>&1 & PIDS="$PIDS $!"
sleep 2
grep -h "co-signer\|bot tss" co.log bot.log

# 6. Fund the threshold address.
cast send -q --rpc-url $RPC --private-key $FUNDER_KEY "$ADDR" --value 1ether
echo "funded: $(cast balance --ether --rpc-url $RPC "$ADDR") ETH"

# 7. Ask the bot server to send, as an AI client would (MCP over HTTP).
U=http://127.0.0.1:8080/mcp; A="Authorization: Bearer $BOT_TOKEN"
J='Content-Type: application/json'; ACC='Accept: application/json, text/event-stream'
S=$(curl -s -D - -o /dev/null -H "$A" -H "$J" -H "$ACC" $U \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"anvil-test","version":"1"}}}' \
  | awk 'tolower($1)=="mcp-session-id:" {print $2}' | tr -d '\r')
curl -s -o /dev/null -H "$A" -H "Mcp-Session-Id: $S" -H "$J" -H "$ACC" $U -d '{"jsonrpc":"2.0","method":"notifications/initialized"}'
call() {
  curl -s -H "$A" -H "Mcp-Session-Id: $S" -H "$J" -H "$ACC" $U \
    -d "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"send\",\"arguments\":{\"chain_id\":$CHAIN,\"to\":\"$1\",\"amount\":\"$2\"}}}" \
    | sed -n 's/^data: //p' | grep jsonrpc
}
echo "--- send 0.002 ETH (\$5) to the allowed recipient"
OUT=$(call $RECIPIENT 0.002)
echo "$OUT" | grep -o '"outflow_usd":"[0-9.]*"' | head -1   # $5 plus the most it can pay in gas
echo "$OUT" | grep -q '"isError":false' || { echo "FAIL: $OUT"; exit 1; }
HASH=$(echo "$OUT" | grep -o '"tx_hash":"0x[0-9a-f]*"' | head -1 | cut -d'"' -f4)
echo "--- send 0.02 ETH (\$50) : over the \$20 per-send cap, must be refused"
call $RECIPIENT 0.02 | grep -o '"code":"[A-Z_]*"' | head -1
echo "--- send 0.008 ETH (exactly \$20): refused, because its gas takes it over the cap"
call $RECIPIENT 0.008 | grep -o '"code":"[A-Z_]*"' | head -1
echo "--- send to a stranger: must be refused"
call 0x000000000000000000000000000000000000dEaD 0.001 | grep -o '"code":"[A-Z_]*"' | head -1

# 8. Check the chain.
sleep 2
FROM=$(cast tx --rpc-url $RPC "$HASH" from)
STATUS=$(cast receipt --rpc-url $RPC "$HASH" status)
echo "tx $HASH"
echo "from $FROM, status $STATUS"
echo "recipient balance: $(cast balance --ether --rpc-url $RPC $RECIPIENT) ETH"
echo "--- co-signer audit log (its own copy, on its side)"
grep -o '"event":"[a-z_]*"' co/state/audit.jsonl
[ "$(echo "$FROM" | tr A-F a-f)" = "$(echo "$ADDR" | tr A-F a-f)" ] && echo "PASS: sent from the threshold address" || { echo "FAIL"; exit 1; }
