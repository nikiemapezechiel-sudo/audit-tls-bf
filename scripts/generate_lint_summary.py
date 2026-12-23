#!/usr/bin/env python3
"""
Génère lint_summary.json — version allégée de lint_results.json
Facile à charger dans le dashboard HTML.

USAGE : python3 generate_lint_summary.py
ENTRÉE : ../data/lint_results.json
SORTIE : ../data/analysis/lint_summary.json  (~10x plus petit)
"""
import json
from pathlib import Path
from collections import Counter

INPUT  = Path("../data/lint_results.json")
OUTPUT = Path("../data/analysis/lint_summary.json")

print("Chargement de lint_results.json...")
data = json.loads(INPUT.read_text())
results = data.get("results", [])
stats   = data.get("stats", {})

print(f"  {len(results)} entrées trouvées")

# ── Comptage des violations ───────────────────────────────
viol_counter   = Counter()
warn_counter   = Counter()
status_counts  = {"has_violations": 0, "clean": 0, "no_cert": 0}
tls_version_viol = Counter()  # violations par version TLS

for r in results:
    if not r.get("cert_available"):
        status_counts["no_cert"] += 1
        continue

    lint = r.get("lint", {})
    if not lint:
        continue

    violations = lint.get("violations", [])
    if violations:
        status_counts["has_violations"] += 1
        for v in violations:
            if v.get("status") == "fatal":
                viol_counter[v["linter"]] += 1
            elif v.get("status") == "error":
                viol_counter[v["linter"]] += 1
    else:
        status_counts["clean"] += 1

    # Warnings séparément
    summary = lint.get("summary", {})
    if summary.get("warn", 0) > 0:
        warn_counter["total_with_warnings"] += 1

# ── Top violations ────────────────────────────────────────
top_violations = [
    {"linter": name, "count": count,
     "pct": round(count / max(len(results), 1) * 100, 1)}
    for name, count in viol_counter.most_common(20)
]

# ── Résumé final ──────────────────────────────────────────
summary = {
    "stats": stats,
    "total_analyzed":    len(results),
    "has_violations":    status_counts["has_violations"],
    "clean_certs":       status_counts["clean"],
    "no_cert":           status_counts["no_cert"],
    "violation_rate_pct": round(status_counts["has_violations"] / max(len(results),1) * 100, 1),
    "conformity_rate_pct": round(status_counts["clean"] / max(len(results),1) * 100, 1),
    "top_violations":    top_violations,
    "total_unique_violation_types": len(viol_counter),
}

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
OUTPUT.write_text(json.dumps(summary, indent=2, ensure_ascii=False))

size_in  = INPUT.stat().st_size  // 1024
size_out = OUTPUT.stat().st_size // 1024

print(f"\n  lint_results.json  : {size_in} KB")
print(f"  lint_summary.json  : {size_out} KB  ({round(size_in/max(size_out,1))}x plus petit)")
print(f"\n  Certificats avec violations : {status_counts['has_violations']} ({summary['violation_rate_pct']}%)")
print(f"  Certificats conformes       : {status_counts['clean']} ({summary['conformity_rate_pct']}%)")
print(f"\n  Top 5 violations :")
for v in top_violations[:5]:
    print(f"    {v['linter']:50s} : {v['count']:4d} ({v['pct']}%)")
print(f"\n  Fichier généré : {OUTPUT}")
print(f"  → Chargez lint_summary.json dans le dashboard")
