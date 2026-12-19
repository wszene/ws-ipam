# ws-ipam

Schlankes, selbst gehostetes IPAM (IP Address Management) für VLAN-übergreifende Netzwerk-Scans ohne überladenen Funktionsumfang.

## Funktionen

* **VLAN-übergreifendes Scannen:** Asynchroner ICMP-Ping (`icmplib`) über konfigurierte Subnetze (CIDR) und IP-Bereiche im Hintergrund sowie per Button „Jetzt scannen“.

* **Konfigurierbares Scan-Intervall & Fehlversuchsgrenze:**

  * Hintergrund-Scan-Intervall über feste Presets (`5 min`, `10 min`, `20 min`, `30 min`, `60 min`) oder manuelle Eingabe in Sekunden in den Einstellungen anpassbar (intern in Sekunden gespeichert).

  * Erreichbare IPs werden als `belegt` markiert und `fail_count` auf `0` gesetzt.

  * Schlägt ein Ping bei einer zuvor als `belegt` markierten IP fehl, wird `fail_count` erhöht; ab dem konfigurierten Schwellenwert (`max_fail_count`, Standard: `5`) wechselt der Status auf `nicht_erreichbar`, sodass die IP gezielt geprüft und manuell wieder als `frei` freigegeben werden kann.

* **Last-Scan-Anzeige & Zeitzone:** Zeigt pro Bereich den Zeitpunkt des letzten Scans formatiert als `TT.MM.JJJJ - HH:MM Uhr` (unter Berücksichtigung von `Europe/Berlin` / `TZ`) direkt neben dem aktiven Scan-Intervall an.

* **DNS-Auflösung, MAC-Adresse & Host-Details:** Automatischer Reverse-DNS-Lookup (`PTR`) bei Treffern, ARP-Erkennung sowie im Bearbeiten-Modal Felder für manuellen Hostnamen, MAC-Adresse, Patchpanel, Switch/Port, Kabelbezeichnung und Notizen.

* **Einstellungen & Login:** Zentrale Einstellungsseite (`/settings`) für Toolname, Scan-Intervall, Fehlversuchsgrenze und DNS-Server sowie optionale Cookie-basierte Anmeldung (`/login`).

* **Farbcodierte VLAN-Übersicht:** Übersicht pro VLAN/Subnetz mit Kennzahlen (`Belegt`, `Nicht erreichbar`, `Frei`) und Detailansicht mit Such- und Statusfilter.

## Hinweise zu großen Netzen (z. B. `/16`)

Standardmäßig begrenzt `ws-ipam` die Größe eines einzelnen CIDR-Subnetzes oder IP-Bereichs auf **maximal `4096` IPs** (entspricht einem `/20`-Netz), damit bei versehentlich sehr großen Netzen wie `/16` (65.534 Hosts) nicht sofort zehntausende Datenbankeinträge und parallele Pings erzeugt werden.

* **Empfohlenes Vorgehen:** Große `/16`-Netze in genutzte Teilbereiche aufteilen (z. B. `10.10.1.0/24` oder `10.10.10.1-10.10.10.250`).
* **Limit im Code anpassen:** Falls ein komplettes `/16`-Netz am Stück angelegt werden soll, in `app/scanner.py` innerhalb von `parse_target_ips()` die beiden Prüfungen von `4096` auf `65536` erhöhen:

```python
# In app/scanner.py -> parse_target_ips()

# 1. Für IP-Bereiche (z. B. 10.10.0.1-10.10.255.254):
if count > 65536:
    raise ValueError("Bereich ist zu groß (maximal 65536 IPs pro Eintrag).")

# 2. Für CIDR-Subnetze (z. B. 10.10.0.0/16):
if len(hosts) > 65536:
    raise ValueError("Subnetz ist zu groß (maximal 65536 Hosts pro Eintrag).")
```

*(Hinweis: Bei `65.534` Hosts dauert ein kompletter Scan-Durchlauf entsprechend länger; gegebenenfalls empfiehlt sich ein größeres Scan-Intervall sowie eine angepasste `PING_CONCURRENCY`.)*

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
\---ws-ipam
    |   .gitignore
    |   docker-compose.yaml
    |   Dockerfile
    |   LICENSE
    |   README.md
    |   requirements.txt
    +---app
    |   |   database.py
    |   |   deps.py
    |   |   main.py
    |   |   pve.py
    |   |   scanner.py
    |   |   __init__.py
    |   |
    |   +---routers
    |   |       auth.py
    |   |       scans.py
    |   |       settings.py
    |   |       vlans.py
    |   |       __init__.py
    |   |
    |   +---static
    |   |       style.css
    |   |
    |   \---templates
    |           index.html
    |           login.html
    |           settings.html
    |           vlan_detail.html
    |
    +---data
    \---docs
            git-und-server-update.md
            pve-api-user-einrichten.md
```

## Changelog

## [2026-12-19]

### Added
- **Datenbankschema (`app/database.py`):**
  - Neue Spalten in `vlans`: `scan_interval_seconds`, `max_fail_count` und `last_scan` inklusive Schema-Migrationen (`_ensure_column`) und Index `idx_vlans_last_scan`.
  - Neue Spalte in `ips`: `reservation_note` (`INTEGER NOT NULL DEFAULT 0`), um Reservierungs-Kommentare von manuellen Notizen zu unterscheiden.
  - Tabellen und Hilfsfunktionen für die Proxmox-VE-API-Anbindung: `pve_clusters` (mehrere Cluster mit API-Token, SSL/Timeout-Optionen und Sync-Status), `pve_guests` (VM-/LXC-Inventar-Cache), `pve_guest_interfaces` (1:n-Multi-NIC-/Multi-IP-Zuordnung) sowie `list_pve_clusters`, `upsert_pve_guest`, `replace_pve_guest_interfaces` und `find_pve_matches_for_ip`.
- **IP-Reservierung & Status „reserviert“:**
  - Neuer Endpunkt `POST /ips/{ip_id}/reserve` in `app/routers/vlans.py` (erlaubt Reservierung ausschließlich bei `status == 'frei'`, setzt `reservation_note = 1` und `fail_count = 0`).
  - Statusfilter in der VLAN-Detailansicht um `reserviert` erweitert sowie `reserviert_count` auf der Startseite ergänzt.
  - Neuer grüner **„Reservieren“**-Button (`js-reserve-ip-btn`) in der Aktionsspalte freier IPs samt `<dialog id="reserveIpModal">` für den Reservierungskommentar in `vlan_detail.html`.
  - Legenden-Badge, Akkordeon-Zähler und Kachel-Status für `reserviert` in `index.html` ergänzt (inkl. Notiz im Kachel-Tooltip).
- **UI & Styling (`style.css`):**
  - Neue CSS-Variablen und Regeln für den Status `reserviert` (`--res-bg`, `--res-border`, `--res-text`, `--res-tile-bg`, `.status-reserviert`, `.tile-reserviert`).
  - Neue CSS-Variablen und Button-Regeln für `button.js-reserve-ip-btn` (`--bg-reserve`, `--bg-reserve-hover`, `--border-reserve`, `--text-reserve`) jeweils für Standard-Dark- und High-Contrast-Theme.
  - `.notice-error`-Bannerklasse in `style.css` ergänzt.

### Changed
- **PVE-Anreicherung & Scanner-Logik (`app/scanner.py`):**
  - `apply_pve_enrichment()` gleicht VLAN-Scans gegen den PVE-Cache ab (MAC-Adressen, bereinigte Notizen ohne Secrets/Trennlinien, `is_static = 1` sowie Filterung auf `pve_enabled` und optional `pve_cluster_id`).
  - `scan_vlan()` liest `reservation_note` mit aus: Bei nicht erreichbaren IPs bleibt `status == 'reserviert'` samt Kommentar und `fail_count = 0` unverändert erhalten.
  - Sobald eine reservierte IP wieder erreichbar ist (`alive == True`), wird `status = 'belegt'`, `fail_count = 0`, `reservation_note = 0` gesetzt und der Reservierungs-Kommentar (`note`) geleert, sodass der anschließende PVE-Abgleich (`apply_pve_enrichment`) die PVE-Notiz übernehmen kann.
- **IP-Bearbeitung & Freigabe (`app/routers/vlans.py`, `vlan_detail.html`):**
  - Beim manuellen Speichern (`update_ip_details`) wird `reservation_note = 0` gesetzt, damit manuelle Notizen beim nächsten Scan erhalten bleiben.
  - `release_ip` und der **„Freigeben“**-Button unterstützen nun neben `nicht_erreichbar` auch `reserviert` (inkl. angepasster Bestätigungsmeldung und automatischem Löschen von Reservierungs-Notizen).
- **Templates & Cache-Busting:**
  - `index.html` und `vlan_detail.html` vollständig mit allen neuen Feldern, PVE-Cluster-Auswahl, Overrides (`scan_interval_seconds`, `max_fail_count`), Modals und Zählern aktualisiert; `style.css`-Version auf `v=20261219a` (bzw. `v=20261219b` nach der Button-Änderung) angehoben.