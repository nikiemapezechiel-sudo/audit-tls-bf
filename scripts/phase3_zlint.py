#!/usr/bin/env python3
"""
PHASE 3 — Audit de conformité X.509 avec ZLint
Adapté à la structure ZGrab2 réelle (votre version Kali)
"""

import json, os, subprocess, base64, sys
from pathlib import Path
from datetime import datetime, timezone

try:
    from tqdm import tqdm
    HAS_TQDM = True
except ImportError:
    HAS_TQDM = False

DATA_DIR   = Path("../data")
INPUT_FILE = DATA_DIR / "tls_data.json"
OUTPUT_FILE= DATA_DIR / "lint_results.json"
CERTS_DIR  = DATA_DIR / "certs_pem"
CERTS_DIR.mkdir(parents=True, exist_ok=True)

print("=" * 52)
print("  PHASE 3 : Audit ZLint — Certificats X.509   ")
print("=" * 52)

# ── Vérification zlint ────────────────────────────────────
if subprocess.run(["which","zlint"], capture_output=True).returncode != 0:
    print("ERREUR : zlint introuvable.")
    print("  → export PATH=$PATH:$(go env GOPATH)/bin")
    sys.exit(1)

if not INPUT_FILE.exists():
    print(f"ERREUR : {INPUT_FILE} introuvable — lancez phase2 d'abord")
    sys.exit(1)


def extract_cert_pem(record: dict) -> str | None:
    """
    Extrait le certificat depuis la structure ZGrab2 réelle :
      record["data"]["tls"]["result"]["handshake_log"]
             ["server_certificates"]["certificate"]["raw"]
    Le champ "raw" est le DER encodé en base64 (sans en-têtes PEM).
    """
    try:
        raw_b64 = (
            record["data"]["tls"]["result"]["handshake_log"]
                  ["server_certificates"]["certificate"]["raw"]
        )
        der = base64.b64decode(raw_b64)
        b64 = base64.b64encode(der).decode()
        lines = [b64[i:i+64] for i in range(0, len(b64), 64)]
        return "-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n"
    except (KeyError, TypeError, Exception):
        return None


def run_zlint(pem_path: Path) -> dict:
    """Lance zlint et retourne le JSON de résultats."""
    try:
        r = subprocess.run(
            ["zlint", "-format", "json", str(pem_path)],
            capture_output=True, text=True, timeout=30
        )
        # ZLint retourne returncode != 0 si warn/error — on accepte tout tant que stdout a du JSON
        if r.stdout.strip():
            return json.loads(r.stdout)
        return {"error": r.stderr or "no output"}
    except subprocess.TimeoutExpired:
        return {"error": "timeout"}
    except json.JSONDecodeError as e:
        return {"error": f"json error: {e}"}


def summarize_lint(lint: dict) -> dict:
    """Comptabilise les statuts ZLint et liste les violations."""
    if "error" in lint:
        return {"summary": lint, "violations": [], "has_errors": False, "violation_count": 0}
    counts = {"pass":0,"warn":0,"error":0,"fatal":0,"NA":0}
    violations = []
    for name, val in lint.items():
        s = val.get("result","NA") if isinstance(val, dict) else str(val)
        counts[s] = counts.get(s, 0) + 1
        if s in ("error","fatal"):
            violations.append({"linter": name, "status": s})
    return {
        "summary": counts,
        "violations": violations,
        "has_errors": counts["error"] > 0 or counts["fatal"] > 0,
        "violation_count": len(violations)
    }


def get_tls_version(record: dict) -> str | None:
    """
    Lit la VRAIE version TLS négociée.
    Votre ZGrab2 la met dans supported_versions.selected_version,
    pas dans server_hello.version (qui est toujours TLS 1.2 pour compatibilité).
    """
    try:
        hs = record["data"]["tls"]["result"]["handshake_log"]
        # Priorité : supported_versions (TLS 1.3 réel)
        sv = hs["server_hello"].get("supported_versions", {})
        if sv and sv.get("selected_version"):
            return sv["selected_version"].get("name")
        # Fallback : version classique
        return hs["server_hello"]["version"].get("name")
    except (KeyError, TypeError):
        return None


# ── Chargement ────────────────────────────────────────────
print(f"\n  Lecture de : {INPUT_FILE}")
records = []
with open(INPUT_FILE) as f:
    for line in f:
        line = line.strip()
        if line:
            try:
                records.append(json.loads(line))
            except:
                continue
print(f"  {len(records)} enregistrements chargés")

# Filtrer seulement les succès
success_records = [r for r in records if r.get("data",{}).get("tls",{}).get("status") == "success"]
print(f"  {len(success_records)} handshakes réussis (status=success)\n")

stats = {
    "total": len(records),
    "success_records": len(success_records),
    "cert_extracted": 0,
    "cert_missing": 0,
    "zlint_success": 0,
    "zlint_error": 0,
    "has_violations": 0,
    "clean_certs": 0
}

results = []
iterator = tqdm(success_records, desc="Audit ZLint") if HAS_TQDM else success_records

for i, record in enumerate(iterator):
    ip = record.get("ip", f"unknown_{i}")

    # 1. Extraire la version TLS réelle
    tls_version = get_tls_version(record)

    # 2. Extraire la suite cryptographique
    cipher_suite = None
    try:
        cipher_suite = record["data"]["tls"]["result"]["handshake_log"]["server_hello"]["cipher_suite"].get("name")
    except (KeyError, TypeError):
        pass

    # 3. Extraire le certificat
    pem = extract_cert_pem(record)
    if pem is None:
        stats["cert_missing"] += 1
        results.append({"ip": ip, "cert_available": False,
                        "tls_version": tls_version, "cipher_suite": cipher_suite, "lint": None})
        continue

    stats["cert_extracted"] += 1

    # 4. Sauvegarder le PEM
    safe_ip = ip.replace(".", "_").replace(":", "_")
    pem_path = CERTS_DIR / f"cert_{safe_ip}.pem"
    pem_path.write_text(pem)

    # 5. ZLint
    lint_raw     = run_zlint(pem_path)
    lint_summary = summarize_lint(lint_raw)

    if "error" not in lint_raw:
        stats["zlint_success"] += 1
        if lint_summary["has_errors"]:
            stats["has_violations"] += 1
        else:
            stats["clean_certs"] += 1
    else:
        stats["zlint_error"] += 1

    results.append({
        "ip": ip,
        "cert_available": True,
        "tls_version": tls_version,
        "cipher_suite": cipher_suite,
        "pem_path": str(pem_path),
        "lint": lint_summary
    })

# ── Sauvegarde ────────────────────────────────────────────
OUTPUT_FILE.write_text(json.dumps({"stats": stats, "results": results}, indent=2, ensure_ascii=False))

n = max(stats["zlint_success"], 1)
print(f"\n{'='*52}")
print("  RÉSULTATS PHASE 3")
print(f"{'='*52}")
print(f"  Total enregistrements    : {stats['total']}")
print(f"  Handshakes success       : {stats['success_records']}")
print(f"  Certificats extraits     : {stats['cert_extracted']}")
print(f"  Certificats manquants    : {stats['cert_missing']}")
print(f"  ZLint réussi             : {stats['zlint_success']}")
print(f"  Certs avec violations    : {stats['has_violations']}  ({stats['has_violations']/n*100:.1f}%)")
print(f"  Certs conformes          : {stats['clean_certs']}  ({stats['clean_certs']/n*100:.1f}%)")
print(f"")
print(f"  Fichier : {OUTPUT_FILE}")
print(f"  → Prochaine étape : python3 phase4_analyze.py")
