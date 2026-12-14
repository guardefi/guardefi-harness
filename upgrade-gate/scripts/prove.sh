#!/usr/bin/env bash
# Decide SHIP or NO_SHIP for one candidate implementation against the spec.
# Usage: scripts/prove.sh <ContractName>
# Prints one JSON line: {"contract","verdict","codehash","reasons":[...]}
# Exit 0 on SHIP, 1 on NO_SHIP. Holds no keys; signing happens elsewhere.
set -euo pipefail
cd "$(dirname "$0")/.."
exec node ../core/cli.js prove . "$1"
