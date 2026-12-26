#!/usr/bin/env bash
# Linux verification for Gehlen: test suite + real Tor .onion exchange.
# Run on a Linux host (or WSL2 with virtualization enabled):
#   bash scripts/linux_check.sh
# Requires: python3.11+ (or python3 with a compatible stdlib), curl/network
# access to dist.torproject.org and the Tor network.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== OS =="
head -3 /etc/os-release
uname -m
python3 --version

echo "== unit tests (GUI test skips without DISPLAY/tkinter) =="
PYTHONPATH=src python3 -m unittest discover -s tests 2>&1 | tail -5

echo "== fetch Linux tor bundle =="
TOR_DIR=/tmp/gehlen-tor-linux
python3 scripts/fetch_tor.py --dest "$TOR_DIR"
TOR_BIN="$(find "$TOR_DIR" -name tor -type f | head -1)"
echo "tor binary: $TOR_BIN"
"$TOR_BIN" --version | head -1

echo "== real .onion end-to-end (two hidden services) =="
python3 scripts/onion_e2e.py --tor-exe "$TOR_BIN" --tor-timeout 300
