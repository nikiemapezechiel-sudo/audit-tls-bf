#!/usr/bin/env python3
"""Génère bf_ip_ranges.txt à partir des délégations officielles AFRINIC (code pays BF)."""
import ipaddress, urllib.request
URL = "https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest"
nets = []
for line in urllib.request.urlopen(URL, timeout=60).read().decode().splitlines():
    f = line.split("|")
    if len(f) > 6 and f[1] == "BF" and f[2] == "ipv4" and f[6] in ("allocated", "assigned"):
        start = ipaddress.IPv4Address(f[3])
        nets += ipaddress.summarize_address_range(start, start + int(f[4]) - 1)
if not nets:
    raise SystemExit("Aucune plage BF trouvée : arrêt.")
with open("bf_ip_ranges.txt", "w") as out:
    out.writelines(f"{n}\n" for n in ipaddress.collapse_addresses(nets))
print(len(nets), "blocs,", sum(n.num_addresses for n in nets), "adresses")
