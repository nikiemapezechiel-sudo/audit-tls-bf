#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
bash phase1_scan.sh
bash phase2_zgrab.sh
python3 phase3_zlint.py
python3 phase4_analyze.py
python3 generate_lint_summary.py
