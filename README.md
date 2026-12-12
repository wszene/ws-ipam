# ws-ipam

Schlankes, selbst gehostetes IPAM (IP Address Management) für VLAN-übergreifende Netzwerk-Scans ohne überladenen Funktionsumfang.

## Funktionen

- **VLAN-übergreifendes Scannen:** Asynchroner ICMP-Ping (`icmplib`) über konfigurierte Subnetze (CIDR) im Hintergrund sowie per Button „Jetzt scannen“.
- **Status- und Offline-Logik:**
  - Erreichbare IPs werden als `belegt` markiert und `fail_count` auf `0` gesetzt.
  - Schlägt ein Ping bei einer zuvor als `belegt` markierten IP fehl, wird `fail_count` erhöht.
  - Ab **5 aufeinanderfolgenden Fehlschlägen** wechselt der Status auf `nicht_erreichbar`, sodass die IP gezielt geprüft und manuell wieder als `frei` freigegeben werden kann.
- **DNS-Auflösung & manueller Hostname:** Automatischer Reverse-DNS-Lookup (`PTR`) bei Treffern, ergänzt um ein Feld für manuelle Hostnamen, falls kein DNS-Eintrag vorhanden ist oder ein eigener Name gewünscht ist.
- **Notizen pro Host:** Individuelle Notizfelder direkt an jeder IP-Adresse.
- **Farbcodierte VLAN-Übersicht:** Tab-Navigation pro VLAN/Subnetz mit Kennzahlen (`Belegt`, `Nicht erreichbar`, `Frei`) und farblicher Hervorhebung.

## Projektstruktur

```text
ws-ipam/
├── app/
│   ├── __init__.py
│   ├── main.py          # FastAPI-App, Hintergrund-Scanner & Routen
│   ├── database.py      # SQLite-Verbindung & Schema (vlans, ips)
│   ├── scanner.py       # Asynchroner ICMP-Ping & DNS-Lookup
│   └── templates/
│       └── index.html   # Weboberfläche
├── data/                # Persistente SQLite-Datenbank (ipam.db)
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
└── README.md