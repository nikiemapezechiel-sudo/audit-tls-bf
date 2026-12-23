# Audit HTTPS/TLS des serveurs web au Burkina Faso

Projet de Master 1 : ZMap → ZGrab2 → ZLint → analyse Python.

## Installation
`sudo apt install zmap golang`, puis
`go install github.com/zmap/zgrab2/cmd/zgrab2@latest`,
`go install github.com/zmap/zlint/v3/cmd/zlint@latest`,
`pip install -r requirements.txt`

## Utilisation
`sudo bash scripts/master_pipeline.sh` (zgrab2 et zlint doivent être dans le PATH de root)

## Limites
- HSTS n'est pas mesuré (le module `tls` de ZGrab2 n'envoie pas de requête HTTP).
- Un certificat compté « valide » est non expiré et non auto-signé ; la chaîne et la révocation ne sont pas vérifiées.
- La détection des certificats auto-signés compare les noms (CN) de l'émetteur et du sujet.

## Éthique
Ne scanner qu'avec autorisation, à débit limité, en respectant les demandes d'exclusion.
Aucune donnée de scan (IP, certificats) n'est publiée dans ce dépôt.
