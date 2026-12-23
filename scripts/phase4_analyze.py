#!/usr/bin/env python3
"""
PHASE 4 — Analyse des données TLS collectées
Adapté à la structure ZGrab2 réelle (votre version Kali)
"""

import json, sys
from pathlib import Path
from collections import Counter
from datetime import datetime, timezone

try:
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    HAS_MPL = True
except ImportError:
    HAS_MPL = False
    print("  (pip install matplotlib pour les graphiques)")

DATA_DIR   = Path("../data")
OUTPUT_DIR = DATA_DIR / "analysis"
FIGURES_DIR= OUTPUT_DIR / "figures"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
FIGURES_DIR.mkdir(parents=True, exist_ok=True)


WEAK_CIPHERS = ["RC4","NULL","EXPORT","DES","3DES","RC2","ANON"]

print("=" * 52)
print("  PHASE 4 : Analyse des données TLS           ")
print("=" * 52)


def get_tls_version(record: dict) -> str | None:
    """
    Version TLS réelle depuis supported_versions.selected_version
    (spécificité de votre ZGrab2 : server_hello.version = toujours TLS1.2
     mais la vraie version négociée est dans supported_versions)
    """
    try:
        hs = record["data"]["tls"]["result"]["handshake_log"]
        sv = hs["server_hello"].get("supported_versions", {})
        if sv and sv.get("selected_version"):
            return sv["selected_version"].get("name")
        return hs["server_hello"]["version"].get("name")
    except (KeyError, TypeError):
        return None


def parse_record(record: dict) -> dict | None:
    """Normalise un enregistrement ZGrab2 vers un dict plat."""
    try:
        ip     = record.get("ip", "")
        status = record.get("data", {}).get("tls", {}).get("status", "")
        if status != "success":
            return {"ip": ip, "status": status}

        hs = record["data"]["tls"]["result"]["handshake_log"]
        sh = hs.get("server_hello", {})

        # ── Version TLS réelle ──────────────────────────
        tls_version = get_tls_version(record)

        # ── Suite cryptographique ───────────────────────
        cipher_suite = sh.get("cipher_suite", {}).get("name", "")

        # ── Certificat ──────────────────────────────────
        cert_data   = hs.get("server_certificates", {}).get("certificate", {})
        cert_parsed = cert_data.get("parsed", {})

        issuer_cn  = ""
        subject_cn = ""
        try:
            issuer_cn  = cert_parsed.get("issuer",  {}).get("common_name", [""])[0]
            subject_cn = cert_parsed.get("subject", {}).get("common_name", [""])[0]
        except (IndexError, TypeError):
            pass

        # ── Expiration ──────────────────────────────────
        is_expired = False
        try:
            end_str = cert_parsed["validity"]["end"]
            end_dt  = datetime.fromisoformat(end_str.replace("Z", "+00:00"))
            is_expired = end_dt < datetime.now(timezone.utc)
        except (KeyError, ValueError, TypeError):
            pass

        # ── Auto-signé ──────────────────────────────────
        is_self_signed = bool(issuer_cn and subject_cn and issuer_cn == subject_cn)

        # ── HSTS (non capturé par zgrab2 tls seul) ──────
        # zgrab2 module "tls" ne fait pas de requête HTTP
        # → HSTS non disponible dans ce fichier
        hsts = False

        # ── Forward Secrecy ─────────────────────────────
        forward_secrecy = tls_version == "TLSv1.3" or any(k in cipher_suite for k in ("ECDHE","DHE","CHACHA"))

        # ── Suites faibles ──────────────────────────────
        weak_cipher = next((w for w in WEAK_CIPHERS if w in cipher_suite.upper()), None)

        return {
            "ip":             ip,
            "status":         "success",
            "tls_version":    tls_version,
            "cipher_suite":   cipher_suite,
            "issuer_cn":      issuer_cn,
            "subject_cn":     subject_cn,
            "is_expired":     is_expired,
            "is_self_signed": is_self_signed,
            "hsts":           hsts,
            "forward_secrecy":forward_secrecy,
            "weak_cipher":    weak_cipher,
        }
    except Exception as e:
        return None


def compute_stats(records: list) -> dict:
    success = [r for r in records if r and r.get("status") == "success"]
    n = len(success)
    if n == 0:
        return {"error": "Aucun enregistrement success", "total_hosts": len(records)}

    version_counts = Counter(r.get("tls_version") or "Inconnu" for r in success)
    modern    = sum(1 for r in success if r.get("tls_version") in ("TLSv1.2","TLSv1.3"))
    expired   = sum(1 for r in success if r.get("is_expired"))
    self_sign = sum(1 for r in success if r.get("is_self_signed"))
    valid_cert= sum(1 for r in success if not r.get("is_expired") and not r.get("is_self_signed"))
    fwd_sec   = sum(1 for r in success if r.get("forward_secrecy"))
    weak      = sum(1 for r in success if r.get("weak_cipher"))

    def pct(c): return round(c / n * 100, 1)

    return {
        "total_hosts":          len(records),
        "successful_handshakes":n,
        "tls_versions":         dict(version_counts),
        "modern_tls_pct":       pct(modern),
        "obsolete_tls_pct":     pct(n - modern),
        "valid_cert_pct":       pct(valid_cert),
        "expired_cert_pct":     pct(expired),
        "self_signed_pct":      pct(self_sign),
        "hsts_pct":             0.0,   # non capturé par zgrab2 tls
        "forward_secrecy_pct":  pct(fwd_sec),
        "weak_cipher_pct":      pct(weak),
        "critical_cipher_pct":  pct(sum(1 for r in success
                                        if r.get("weak_cipher") in ("RC4","NULL","EXPORT"))),
    }


def generate_charts(stats: dict):
    if not HAS_MPL:
        return
    plt.style.use('seaborn-v0_8-whitegrid')

    # ── Graphique 1 : Versions TLS ──────────────────────
    versions = stats.get("tls_versions", {})
    # Trier par ordre logique
    order = ["TLSv1.3","TLSv1.2","TLSv1.1","TLSv1.0","SSLv3","Inconnu"]
    labels = [v for v in order if v in versions]
    values = [versions[v] for v in labels]
    colors = ['#2ecc71','#f39c12','#e74c3c','#c0392b','#7f1d1d','#95a5a6'][:len(labels)]

    fig, ax = plt.subplots(figsize=(8, 5))
    bars = ax.bar(labels, values, color=colors, edgecolor='white', linewidth=1.5)
    for bar, val in zip(bars, values):
        ax.text(bar.get_x()+bar.get_width()/2, bar.get_height()+2,
                str(val), ha='center', va='bottom', fontsize=10, fontweight='bold')
    ax.set_title(f"Versions TLS — Serveurs web burkinabè\n(n={stats['successful_handshakes']} handshakes réussis)",
                 fontsize=12, fontweight='bold')
    ax.set_ylabel("Nombre de serveurs")
    plt.tight_layout()
    plt.savefig(FIGURES_DIR/"tls_versions.png", dpi=150, bbox_inches='tight')
    plt.close()

    # ── Graphique 2 : Certificats (camembert) ───────────
    cert_labels = ['Valides','Auto-signés','Expirés']
    cert_values = [stats['valid_cert_pct'], stats['self_signed_pct'], stats['expired_cert_pct']]
    cert_colors = ['#2ecc71','#e67e22','#e74c3c']
    fig, ax = plt.subplots(figsize=(6, 5))
    wedges, texts, autotexts = ax.pie(
        cert_values, labels=cert_labels, colors=cert_colors,
        autopct='%1.1f%%', startangle=90,
        textprops={'fontsize':11}
    )
    ax.set_title("Statut des certificats X.509\nBurkina Faso — Audit 2026",
                 fontsize=12, fontweight='bold')
    plt.tight_layout()
    plt.savefig(FIGURES_DIR/"cert_status.png", dpi=150, bbox_inches='tight')
    plt.close()

    print(f"  2 graphiques générés dans : {FIGURES_DIR}/")


# ── Exécution ─────────────────────────────────────────────
print(f"\n  Chargement : {DATA_DIR}/tls_data.json")
raw_records = []
with open(DATA_DIR/"tls_data.json") as f:
    for line in f:
        line = line.strip()
        if line:
            try:   raw_records.append(json.loads(line))
            except:pass

print(f"  {len(raw_records)} lignes lues")

records = [parse_record(r) for r in raw_records]
records = [r for r in records if r]
print(f"  {sum(1 for r in records if r.get('status')=='success')} enregistrements success parsés")

print("\n  Calcul des statistiques...")
stats = compute_stats(records)

print("  Génération des graphiques...")
generate_charts(stats)

# Sauvegarde
(OUTPUT_DIR/"stats_summary.json").write_text(
    json.dumps(stats, indent=2, ensure_ascii=False))

print(f"\n{'='*52}")
print("  RÉSULTATS PHASE 4 — Statistiques réelles")
print(f"{'='*52}")
print(f"  Hôtes analysés              : {stats['total_hosts']}")
print(f"  Handshakes réussis          : {stats['successful_handshakes']}")
print(f"  TLS 1.2 ou supérieur        : {stats['modern_tls_pct']}%")
print(f"  Protocoles obsolètes        : {stats['obsolete_tls_pct']}%")
print(f"  Certificats valides         : {stats['valid_cert_pct']}%")
print(f"  Certificats auto-signés     : {stats['self_signed_pct']}%")
print(f"  Certificats expirés         : {stats['expired_cert_pct']}%")
print(f"  Forward Secrecy             : {stats['forward_secrecy_pct']}%")
print(f"  Suites faibles              : {stats['weak_cipher_pct']}%")
print(f"")
print(f"  Versions TLS détectées :")
for ver, cnt in sorted(stats['tls_versions'].items(), key=lambda x:-x[1]):
    pct = round(cnt/max(stats['successful_handshakes'],1)*100,1)
    bar = '█' * int(pct/2)
    print(f"    {ver:12s} : {cnt:5d}  ({pct:5.1f}%)  {bar}")
print(f"")
print(f"  Fichiers générés :")
print(f"    {OUTPUT_DIR}/stats_summary.json")
print(f"    {FIGURES_DIR}/tls_versions.png")
print(f"    {FIGURES_DIR}/cert_status.png")
