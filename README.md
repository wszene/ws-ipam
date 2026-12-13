# ws-ipam

Schlankes, selbst gehostetes IPAM (IP Address Management) für VLAN-übergreifende Netzwerk-Scans ohne überladenen Funktionsumfang.

## Funktionen

- **VLAN-übergreifendes Scannen:** Asynchroner ICMP-Ping (`icmplib`) über konfigurierte Subnetze (CIDR) und IP-Bereiche im Hintergrund sowie per Button „Jetzt scannen“.
- **Konfigurierbares Scan-Intervall & Fehlversuchsgrenze:**
  - Hintergrund-Scan-Intervall über feste Presets (`5 min`, `10 min`, `20 min`, `30 min`, `60 min`) oder manuelle Eingabe in Sekunden in den Einstellungen anpassbar (intern in Sekunden gespeichert).
  - Erreichbare IPs werden als `belegt` markiert und `fail_count` auf `0` gesetzt.
  - Schlägt ein Ping bei einer zuvor als `belegt` markierten IP fehl, wird `fail_count` erhöht; ab dem konfigurierten Schwellenwert (`max_fail_count`, Standard: `5`) wechselt der Status auf `nicht_erreichbar`, sodass die IP gezielt geprüft und manuell wieder als `frei` freigegeben werden kann.
- **Last-Scan-Anzeige & Zeitzone:** Zeigt pro Bereich den Zeitpunkt des letzten Scans formatiert als `TT.MM.JJJJ - HH:MM Uhr` (unter Berücksichtigung von `Europe/Berlin` / `TZ`) direkt neben dem aktiven Scan-Intervall an.
- **DNS-Auflösung, MAC-Adresse & Host-Details:** Automatischer Reverse-DNS-Lookup (`PTR`) bei Treffern, ARP-Erkennung sowie im Bearbeiten-Modal Felder für manuellen Hostnamen, MAC-Adresse, Patchpanel, Switch/Port, Kabelbezeichnung und Notizen.
- **Einstellungen & Login:** Zentrale Einstellungsseite (`/settings`) für Toolname, Scan-Intervall, Fehlversuchsgrenze und DNS-Server sowie optionale Cookie-basierte Anmeldung (`/login`).
- **Farbcodierte VLAN-Übersicht:** Übersicht pro VLAN/Subnetz mit Kennzahlen (`Belegt`, `Nicht erreichbar`, `Frei`) und Detailansicht mit Such- und Statusfilter.

## Installation & Betrieb (Docker)

1. **Repository klonen:**
   ```bash
   git clone https://github.com/wszene/ws-ipam.git
   cd ws-ipam
   ```

2. **Konfiguration prüfen (`docker-compose.yaml`):**
   Passe bei Bedarf Port, Authentifizierung (`AUTH_ENABLED`, `AUTH_USER`, `AUTH_PASSWORD`, `SESSION_SECRET`), Zeitzone (`TZ=Europe/Berlin`) und Datenverzeichnis (`./data:/app/data`) an. Für ICMP-Pings benötigt der Container `NET_RAW` (`cap_add: [NET_RAW]`).

3. **Container bauen und starten:**
   ```bash
   docker compose up -d --build --force-recreate
   ```

4. **Weboberfläche aufrufen:**
   Öffne `http://<HOST-IP>:<PORT>` (z. B. `http://localhost:8080`), lege Subnetze/VLANs an und passe Intervall, Fehlversuchsgrenze und DNS-Server unter **Einstellungen** an.

## Projektstruktur

```text
ws-ipam/
├── app/
│   ├── static/
│   │   └── style.css
│   ├── templates/
│   │   ├── index.html
│   │   ├── login.html
│   │   ├── settings.html
│   │   └── vlan_detail.html
│   ├── __init__.py
│   ├── database.py
│   ├── main.py
│   └── scanner.py
├── data/
├── Dockerfile
├── docker-compose.yaml
├── requirements.txt
├── README.md
├── LICENSE
└── .gitignore
```