#!/bin/bash
# Phase 2 : handshakes TLS
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p ~/.config/zgrab2 && touch ~/.config/zgrab2/blocklist.conf
grep -E '^[0-9.]+$' ../data/hosts_443.csv | zgrab2 tls --port=443 --senders=200 --output-file=../data/tls_data.json
