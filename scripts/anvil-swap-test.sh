#!/bin/sh
# Uniswap v3 swap test on an Anvil fork of Ethereum mainnet: bot server + separate co-signer,
# against the real Uniswap pools. Run from the keyshare repo root after
# `cargo build --release -p keyshare-mcp`. Needs Foundry (anvil, cast) on PATH.
# KEYSHARE_FORK_URL picks the mainnet RPC. Everything goes in ./anvil-swap-test and is thrown away.
set -eu
BIN=${KEYSHARE_BIN:-$PWD/target/release/keyshare-mcp}
W=${KEYSHARE_TEST_DIR:-$PWD/anvil-swap-test}
FORK=${KEYSHARE_FORK_URL:-https://ethereum-rpc.publicnode.com}
rm -rf "$W"; mkdir -p "$W/bot" "$W/co"; cd "$W"

OWNER_KEY=0x2a871d0798f97d79848a013d4936a73bf4cc922c825d33c1cf7073dff6d409c6   # Anvil account 9
RPC=http://127.0.0.1:8545
CHAIN=1
WETH=0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2
USDC=0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48
ROUTER=0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45   # SwapRouter02
QUOTER=0x61fFE014bA17989E743c5F6cB21bF9697530B21e   # QuoterV2

anvil --silent --fork-url "$FORK" > anvil.log 2>&1 & PIDS=$!
trap 'kill $PIDS 2>/dev/null || true' EXIT
sleep 4
[ "$(cast chain-id --rpc-url $RPC)" = 1 ] || { echo "FAIL: the fork is not Ethereum mainnet"; exit 1; }

# The price table must be close to the pools, or the swap is refused as too far off. Take
# today's ETH price from the 0.05% WETH/USDC pool.
Q=$(cast call --rpc-url $RPC $QUOTER \
  "quoteExactInputSingle((address,address,uint256,uint24,uint160))(uint256,uint160,uint32,uint256)" \
  "($WETH,$USDC,1000000000000000000,500,0)" | head -1 | cut -d' ' -f1)
ETH_USD=$(echo "$Q" | awk '{printf "%.2f", $1 / 1000000}')
echo "ETH price from the pool: \$$ETH_USD"

# 1. Signed policy, one copy per side. The router may be called only through exactInputSingle.
cat > bot/policy.toml <<EOF
version = 1
[[prices]]
chain_id = $CHAIN
decimals = 18
usd = "$ETH_USD"
[[prices]]
chain_id = $CHAIN
token = "$WETH"
decimals = 18
usd = "$ETH_USD"
[[prices]]
chain_id = $CHAIN
token = "$USDC"
decimals = 6
usd = "1"
[bots.tss.core]
chains = [$CHAIN]
per_tx_cap_usd = 20
daily_cap_usd = 50
recipients_allow = []
[[bots.tss.core.contracts_allow]]
addr = "$USDC"
selectors = ["0x095ea7b3"]   # approve (exact amounts only)
[[bots.tss.core.contracts_allow]]
addr = "$ROUTER"
selectors = ["0x04e45aaf"]   # exactInputSingle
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
[chains.uniswap_v3]
router = "$ROUTER"
quoter = "$QUOTER"
weth = "$WETH"
[bots.tss]
credential_sha256 = "$BOT_HASH"
[bots.tss.threshold]
share = "$W/bot/share.json"
cosigner_url = "http://127.0.0.1:9090"
cosigner_token_env = "COSIGNER_TOKEN"
EOF

# 4. Key, made by both sides together; each writes only its own share.
"$BIN" cosigner-keygen co/cosigner.toml > co-keygen.log 2>&1 & KG=$!
sleep 1
COSIGNER_TOKEN=$CO_TOKEN "$BIN" threshold-keygen bot/keyshare.toml tss > keygen.txt
wait $KG
ADDR=$(awk '/^address:/ {print $2}' keygen.txt)
echo "threshold address: $ADDR"

# 5. Start the co-signer, then the bot server.
"$BIN" cosigner-serve co/cosigner.toml > co.log 2>&1 & PIDS="$PIDS $!"
sleep 1
COSIGNER_TOKEN=$CO_TOKEN "$BIN" serve bot/keyshare.toml > bot.log 2>&1 & PIDS="$PIDS $!"
sleep 2
grep -h "bot tss" bot.log

# 6. Give the threshold address 1 ETH on the fork.
cast rpc --rpc-url $RPC anvil_setBalance "$ADDR" 0xde0b6b3a7640000 > /dev/null
bal() { cast call --rpc-url $RPC "$1" "balanceOf(address)(uint256)" "$ADDR" | cut -d' ' -f1; }

# 7. Swap through the bot server, as an AI client would (MCP over HTTP).
U=http://127.0.0.1:8080/mcp; A="Authorization: Bearer $BOT_TOKEN"
J='Content-Type: application/json'; ACC='Accept: application/json, text/event-stream'
S=$(curl -s -D - -o /dev/null -H "$A" -H "$J" -H "$ACC" $U \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"anvil-test","version":"1"}}}' \
  | awk 'tolower($1)=="mcp-session-id:" {print $2}' | tr -d '\r')
curl -s -o /dev/null -H "$A" -H "Mcp-Session-Id: $S" -H "$J" -H "$ACC" $U -d '{"jsonrpc":"2.0","method":"notifications/initialized"}'
swap() {   # swap <arguments as JSON>
  curl -s -H "$A" -H "Mcp-Session-Id: $S" -H "$J" -H "$ACC" $U \
    -d "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"swap\",\"arguments\":$1}}" \
    | sed -n 's/^data: //p' | grep jsonrpc
}
ok() { echo "$1" | grep -q '"isError":false' || { echo "FAIL: $1"; exit 1; }; }
landed() {   # the swap's transaction succeeded, from the threshold address
  H=$(echo "$1" | grep -o '"tx_hash":"0x[0-9a-f]*"' | tail -1 | cut -d'"' -f4)
  ST=$(cast receipt --rpc-url $RPC "$H" status | cut -d' ' -f1)
  FR=$(cast tx --rpc-url $RPC "$H" from)
  echo "tx $H from $FR, status $ST"
  [ "$ST" = 1 ] || { echo "FAIL: status $ST"; exit 1; }
  [ "$(echo "$FR" | tr A-F a-f)" = "$(echo "$ADDR" | tr A-F a-f)" ] || { echo "FAIL: not from the threshold address"; exit 1; }
}
refused() {   # refused <code> <arguments as JSON>
  GOT=$(swap "$2" | grep -o '"code":"[A-Z_]*"' | head -1 | cut -d'"' -f4)
  echo "$GOT"
  [ "$GOT" = "$1" ] || { echo "FAIL: expected $1"; exit 1; }
}

echo "--- swap 0.005 ETH for USDC"
OUT=$(swap "{\"chain_id\":$CHAIN,\"buy_token\":\"$USDC\",\"amount\":\"0.005\"}")
ok "$OUT"
echo "$OUT" | grep -o '"outflow_usd":"[0-9.]*"' | head -1
landed "$OUT"
BOUGHT=$(bal $USDC); echo "USDC balance: $BOUGHT (6 decimals)"
[ "$BOUGHT" -gt 0 ] || { echo "FAIL: no USDC received"; exit 1; }

echo "--- swap 5 USDC for WETH (approves the router for exactly 5 USDC first)"
OUT=$(swap "{\"chain_id\":$CHAIN,\"sell_token\":\"$USDC\",\"buy_token\":\"$WETH\",\"amount\":\"5\"}")
ok "$OUT"
landed "$OUT"
LEFT=$(bal $USDC); echo "USDC balance: $LEFT"
[ "$LEFT" -eq $((BOUGHT - 5000000)) ] || { echo "FAIL: expected exactly 5 USDC sold"; exit 1; }
ALLOW=$(cast call --rpc-url $RPC $USDC "allowance(address,address)(uint256)" "$ADDR" $ROUTER | cut -d' ' -f1)
echo "router allowance left: $ALLOW"
[ "$ALLOW" = 0 ] || { echo "FAIL: allowance left over"; exit 1; }
GOT_WETH=$(bal $WETH); echo "WETH balance: $GOT_WETH (18 decimals)"
[ "$GOT_WETH" -gt 0 ] || { echo "FAIL: no WETH received"; exit 1; }

echo "--- swap 0.02 ETH (over the \$20 per-send cap): must be refused"
refused PER_TX_CAP_EXCEEDED "{\"chain_id\":$CHAIN,\"buy_token\":\"$USDC\",\"amount\":\"0.02\"}"
echo "--- swap asking for 50% slippage (policy allows 1%): must be refused"
refused SLIPPAGE_TOO_HIGH "{\"chain_id\":$CHAIN,\"buy_token\":\"$USDC\",\"amount\":\"0.001\",\"max_slippage_bps\":5000}"

echo "--- co-signer audit log (its own copy, on its side)"
grep -o '"event":"[a-z_]*"' co/state/audit.jsonl | sort | uniq -c
echo "PASS: swaps signed by both shares and sent from the threshold address"
