#!/usr/bin/env bash
# Proof-gated upgrade demo.
#
# Local (default): starts anvil and uses its well-known test accounts.
#   scripts/demo.sh
#
# Testnet: uses your own Foundry keystore accounts (`cast wallet import`).
#   RPC_URL=https://... ADMIN=<keystore> ATTESTERS="<ks1> <ks2> <ks3>" scripts/demo.sh
#   cast asks for each keystore password. The admin account needs test ETH.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.foundry/bin:$HOME/.local/bin:$PATH"

SPEC=spec/treasury.spec.json
FAILS=0

if [ -z "${RPC_URL:-}" ]; then
  PORT=8555
  RPC_URL="http://127.0.0.1:$PORT"
  anvil --port "$PORT" --silent &
  trap 'kill $! 2>/dev/null' EXIT
  until cast block-number --rpc-url "$RPC_URL" >/dev/null 2>&1; do sleep 0.2; done
  # anvil's public test mnemonic: never holds real funds.
  M="test test test test test test test test test test test junk"
  key() { cast wallet private-key "$M" "$1"; }
  ADMIN_ARGS=(--private-key "$(key 0)")
  ATT_ARGS=("--private-key $(key 1)" "--private-key $(key 2)" "--private-key $(key 3)")
  OUTSIDER_ARGS=(--private-key "$(key 4)")
else
  ADMIN_ARGS=(--account "$ADMIN")
  ATT_ARGS=()
  for a in $ATTESTERS; do ATT_ARGS+=("--account $a"); done
  OUTSIDER_ARGS=()
fi

addr_of() { cast wallet address $1; }
ADMIN_ADDR="$(addr_of "${ADMIN_ARGS[*]}")"
ATT_ADDRS=()
for a in "${ATT_ARGS[@]}"; do ATT_ADDRS+=("$(addr_of "$a")"); done

deploy() { # <Contract> [constructor args...]
  local c="$1"; shift
  local file=Treasury.sol; [ "$c" = GatedProxy ] && file=GatedProxy.sol
  local args=(); [ $# -gt 0 ] && args=(--constructor-args "$@")
  forge create "src/$file:$c" --rpc-url "$RPC_URL" "${ADMIN_ARGS[@]}" --broadcast "${args[@]+"${args[@]}"}" \
    | awk '/Deployed to:/ {print $3}'
}

# Signatures from the given attesters (indexes) over the certificate for a
# codehash, as a Solidity bytes[] literal ordered by signer address.
sign_cert() { # <codehash> <attester index>...
  local codehash="$1"; shift
  local digest baseline nonce policy_hash
  baseline="$(cast codehash "$(cast call "$PROXY" 'implementation()(address)' --rpc-url "$RPC_URL")" --rpc-url "$RPC_URL")"
  nonce="$(cast call "$PROXY" 'nonce()(uint256)' --rpc-url "$RPC_URL")"
  policy_hash="0x$(printf '%064d' 0)"
  digest="$(cast keccak "$(cast abi-encode 'f(bytes32,uint256,uint256,address,bytes32,bytes32,bytes32,bytes32,bytes32,uint256)' \
    "$(cast keccak 'ShipGate.UpgradeCert.v2')" 2 "$CHAIN_ID" "$PROXY" "$SPEC_HASH" "$baseline" "$codehash" "$policy_hash" "$(cast keccak 0x)" "$nonce")")"
  local lines=""
  for i in "$@"; do
    lines+="$(echo "${ATT_ADDRS[$i]}" | tr 'A-F' 'a-f') $(cast wallet sign --no-hash "$digest" ${ATT_ARGS[$i]})"$'\n'
  done
  echo "[$(printf '%s' "$lines" | sort | awk '{print $2}' | paste -sd, -)]"
}

# Try an upgrade and compare the outcome with what should happen.
attempt() { # <label> <expected: accepted|rejected> <impl> <sigs> [sender args...]
  local label="$1" expected="$2" impl="$3" sigs="$4"; shift 4
  local sender=("${ADMIN_ARGS[@]}"); [ $# -gt 0 ] && sender=("$@")
  local out got=accepted why=""
  if ! out="$(cast send "$PROXY" "upgradeTo(address,bytes32,bytes,bytes[])" "$impl" "0x$(printf '%064d' 0)" 0x "$sigs" --rpc-url "$RPC_URL" "${sender[@]}" 2>&1)"; then
    got=rejected
    case "$out" in
      *"$(cast sig "NotEnoughProofs(uint256,uint256)")"*|*NotEnoughProofs*) why="NotEnoughProofs";;
      *"$(cast sig "NotAdmin()")"*|*NotAdmin*) why="NotAdmin";;
      *BadSignatureOrder*) why="BadSignatureOrder";;
      *) why="$(echo "$out" | tail -1)";;
    esac
  fi
  local mark=ok; [ "$got" = "$expected" ] || { mark=UNEXPECTED; FAILS=$((FAILS+1)); }
  printf '  %-44s chain: %-8s %-16s [%s]\n' "$label" "$got" "$why" "$mark"
}

expect() { # <label> <actual> <wanted>
  local mark=ok; [ "$2" = "$3" ] || { mark="UNEXPECTED, wanted $3"; FAILS=$((FAILS+1)); }
  printf '  %-44s %s [%s]\n' "$1" "$2" "$mark"
}

echo "== Setup"
forge build >/dev/null
CHAIN_ID="$(cast chain-id --rpc-url "$RPC_URL")"
SPEC_HASH="$(node ../core/cli.js spec-hash .)"
V1="$(deploy TreasuryV1)"
PROXY="$(deploy GatedProxy "$ADMIN_ADDR" "$SPEC_HASH" "[${ATT_ADDRS[0]},${ATT_ADDRS[1]},${ATT_ADDRS[2]}]" \
  "$V1" "$(cast calldata "initialize(address)" "$ADMIN_ADDR")")"
HOLDER=0x00000000000000000000000000000000000000A1
cast send "$PROXY" "mint(address,uint256)" "$HOLDER" 100 --rpc-url "$RPC_URL" "${ADMIN_ARGS[@]}" >/dev/null
echo "  chain $CHAIN_ID, proxy $PROXY, spec $SPEC_HASH"
echo "  2 of 3 attesters must sign; holder balance 100"

echo "== Proofs (Halmos) and upgrade attempts"
for c in TreasuryV2NoGuard TreasuryV2HiddenTakeover TreasuryV2Backdoor; do
  impl="$(deploy "$c")"
  verdict="$(scripts/prove.sh "$c" || true)"
  echo "  $c: $(echo "$verdict" | jq -r '.verdict + " (" + (.reasons | join("; ")) + ")"')"
  # NO_SHIP means no attester signs. The admin tries anyway.
  attempt "$c, no certificate" rejected "$impl" "[]"
done

V2="$(deploy TreasuryV2)"
verdict="$(scripts/prove.sh TreasuryV2)"
echo "  TreasuryV2: $(echo "$verdict" | jq -r .verdict)"
V2_HASH="$(echo "$verdict" | jq -r .codehash)"
expect "signed hash equals on-chain code hash" "$(cast keccak "$(cast code "$V2" --rpc-url "$RPC_URL")")" "$V2_HASH"
SIGS2="$(sign_cert "$V2_HASH" 0 1)"

UNPROVEN="$(deploy TreasuryV2Unproven)"
attempt "TreasuryV2Unproven, replays V2 certificate" rejected "$UNPROVEN" "$SIGS2"
attempt "TreasuryV2, one signature only" rejected "$V2" "$(sign_cert "$V2_HASH" 2)"
if [ ${#OUTSIDER_ARGS[@]} -gt 0 ]; then
  attempt "TreasuryV2, valid certificate, not admin" rejected "$V2" "$SIGS2" "${OUTSIDER_ARGS[@]}"
fi
expect "implementation still V1" "$(cast call "$PROXY" "implementation()(address)" --rpc-url "$RPC_URL")" "$V1"
attempt "TreasuryV2, valid certificate" accepted "$V2" "$SIGS2"

echo "== After the upgrade"
expect "implementation is V2" "$(cast call "$PROXY" "implementation()(address)" --rpc-url "$RPC_URL")" "$V2"
expect "holder balance kept" "$(cast call "$PROXY" "balanceOf(address)(uint256)" "$HOLDER" --rpc-url "$RPC_URL")" 100
expect "owner kept" "$(cast call "$PROXY" "owner()(address)" --rpc-url "$RPC_URL")" "$ADMIN_ADDR"

echo
if [ "$FAILS" -eq 0 ]; then echo "RESULT: all outcomes as expected"; else echo "RESULT: $FAILS unexpected outcome(s)"; exit 1; fi
