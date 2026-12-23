#!/bin/bash
# Phase 1 : scan TCP/443. N'exécuter qu'avec une autorisation écrite.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p ../data
python3 get_bf_ranges.py
zmap -p 443 -w bf_ip_ranges.txt -b blacklist.conf -r 1000 -o ../data/hosts_443.csv
