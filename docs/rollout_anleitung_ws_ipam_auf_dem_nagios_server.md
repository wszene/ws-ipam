# Rollout-Anleitung: `ws-ipam` auf dem Nagios-Server

Diese Anleitung beschreibt das Ausrollen von **ws-ipam** per Docker Compose auf einem Server, auf dem bereits **Nagios** (`http://<SERVER-IP>/nagios`) läuft.

---

## 1. Architektur & Zielbild

* **Nagios** bleibt unverändert auf Port `80` (bzw. `443`) erreichbar: `http://<SERVER-IP>/nagios`
* **ws-ipam** läuft mit `network_mode: host` (erforderlich für direkte ARP- und ICMP-Scans im lokalen Netz) auf Port `8080`: `http://<SERVER-IP>:8080`
* **Optional:** Aufruf über einen Subpath (`http://<SERVER-IP>/ipam`) mittels Reverse Proxy (Apache/Nginx).

---

## 2. Voraussetzungen prüfen

Melde dich per SSH auf dem Nagios-Server an und prüfe:

### 2.1 Docker & Docker Compose
```bash
docker --version
docker compose version
```

### 2.2 Ist Port `8080` noch frei?
```bash
ss -tulpn | grep 8080
```
* **Keine Ausgabe:** Port `8080` ist frei.
* **Ausgabe vorhanden:** Wähle einen freien Port (z. B. `8081`) und passe `--port` in der `docker-compose.yml` entsprechend an.

### 2.3 Speicherplatz & Zielverzeichnis
```bash
mkdir -p /docker_volumes/ws-ipam/data
cd /docker_volumes/ws-ipam
```
Kopiere den Projektcode (inkl. `Dockerfile`, `app/`, `docker-compose.yml`) in dieses Verzeichnis.

---

## 3. `docker-compose.yml` vorbereiten

Erstelle oder aktualisiere `/docker_volumes/ws-ipam/docker-compose.yml`:

```yaml
services:
  ws-ipam:
    # Baut das Image aus dem lokalen Dockerfile im Projektverzeichnis
    build: .
    # Host-Netzwerk nutzen, damit ARP-/ICMP-Scans im lokalen Netzwerk direkt funktionieren
    network_mode: host
    # Startbefehl für Uvicorn; Port ggf. anpassen, falls auf dem Host bereits belegt
    command: ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080"]
    container_name: ws-ipam
    restart: unless-stopped
    # Erforderlich für das Senden von ICMP-Echo-Requests (Ping) im Container
    cap_add:
      - NET_RAW
    environment:
      # Standard-Scan-Intervall in Sekunden (wird in den UI-Einstellungen überschrieben)
      SCAN_INTERVAL_SECONDS: "300"
      # Login-Schutz aktivieren (true/false)
      AUTH_ENABLED: "true"
      # Zugangsdaten für die Weboberfläche (bitte vor Produktivbetrieb anpassen)
      AUTH_USER: "admin"
      AUTH_PASSWORD: "HIER_STARKES_PASSWORT_EINTRAGEN"
      # Zufälliger Secret-String für die Session-Cookies (mindestens 32 Zeichen)
      SESSION_SECRET: "HIER_ZUFALLSSTRING_MIT_MINDESTENS_32_ZEICHEN_EINTRAGEN"
      # Lebensdauer der Session in Sekunden (86400 s = 24 Stunden)
      SESSION_MAX_AGE_SECONDS: "86400"
      # Zeitzone für Zeitstempel und Log-/Scan-Ausgaben
      TZ: "Europe/Berlin"
    volumes:
      # Persistentes Verzeichnis für SQLite-Datenbank und Einstellungen
      - ./data:/app/data
```

### Starkes `SESSION_SECRET` generieren
```bash
openssl rand -hex 32
```
Füge die Ausgabe als Wert für `SESSION_SECRET` in die `docker-compose.yml` ein.

---

## 4. Validieren & Starten

### 4.1 YAML-Syntax prüfen
```bash
cd /docker_volumes/ws-ipam
docker compose config -q && echo "OK"
```

### 4.2 Image bauen und Container starten
```bash
docker compose up -d --build
```

### 4.3 Status & Logs prüfen
```bash
docker compose ps
docker compose logs -f --tail=50 ws-ipam
```
*Mit `Strg+C` verlässt du die Log-Ansicht.*

### 4.4 Firewall (falls `ufw` oder `firewalld` aktiv ist)
* **UFW (Ubuntu/Debian):**
  ```bash
  ufw allow 8080/tcp comment "ws-ipam Web-UI"
  ufw reload
  ```
* **Firewalld (RHEL/Alma/Rocky):**
  ```bash
  firewall-cmd --permanent --add-port=8080/tcp
  firewall-cmd --reload
  ```

---

## 5. Funktionsprüfung nach dem Rollout

1. **Nagios gegenprüfen:** `http://<SERVER-IP>/nagios` muss weiterhin erreichbar sein.
2. **ws-ipam öffnen:** `http://<SERVER-IP>:8080` im Browser aufrufen und anmelden.
3. **DB-Schema prüfen (inkl. `os`-Spalte für PVE-Gäste):**
   ```bash
   docker compose exec ws-ipam python3 -c '
   import sqlite3
   con = sqlite3.connect("/app/data/ipam.db")
   print("pve_guests columns:", [r[1] for r in con.execute("PRAGMA table_info(pve_guests)")])
   '
   ```
   Erwartete Spalten u. a.: `tags`, `os`, `notes`, `status`.
4. **PVE-Sync & Scan:**
   * Unter **Settings** die PVE-Cluster prüfen und **Sync** ausführen.
   * Einen Bereich öffnen und **Jetzt scannen** ausführen.
   * Bei einer VM/einem LXC auf **Host-Info** klicken und prüfen, ob **OS** und **Tags** direkt unter **VM/LXC** erscheinen.

---

## 6. Optional: Aufruf über `http://<SERVER-IP>/ipam` (Reverse Proxy)

> **Hinweis:** Für einen Subpath wie `/ipam` muss der bestehende Webserver (meist Apache auf dem Nagios-Server) Anfragen an `127.0.0.1:8080` weiterleiten. Da `ws-ipam` in den Templates absolute Pfade (`/static/...`, `/vlan/...`) nutzt, empfiehlt sich für den ersten Rollout der direkte Aufruf über **Port `8080`**.

Beispiel für Apache (nur als Referenz, falls später auf Subpath umgestellt wird):
```apache
# Erforderlich: a2enmod proxy proxy_http headers
<Location /ipam/>
    ProxyPass http://127.0.0.1:8080/
    ProxyPassReverse http://127.0.0.1:8080/
    RequestHeader set X-Forwarded-Proto "http"
    RequestHeader set X-Forwarded-Prefix "/ipam"
</Location>
```

---

## 7. Typische Probleme & Lösungen (Troubleshooting)

### 7.1 `docker compose` meldet YAML-Syntaxfehler
* **Ursache:** Falsche Einrückung oder `-` vor `KEY: VALUE` in `environment:`.
* **Lösung:** `environment:` als Mapping (`KEY: "VALUE"`) formatieren, `cap_add:` und `volumes:` als Listen mit `-`. Danach `docker compose config -q` ausführen.

### 7.2 `Address already in use` beim Start
* **Ursache:** Port `8080` ist auf dem Host bereits belegt.
* **Lösung:** Freien Port suchen (`ss -tulpn | grep 8080`), `--port` in der `docker-compose.yml` ändern (z. B. `8081`) und `docker compose up -d` neu starten.

### 7.3 Ping/Scan zeigt alle Hosts als `frei` oder `nicht_erreichbar`
* **Ursache:** Fehlende `NET_RAW`-Capability oder fehlendes `network_mode: host`.
* **Lösung:** Sicherstellen, dass in `docker-compose.yml` sowohl `network_mode: host` als auch `cap_add: [NET_RAW]` gesetzt sind.
* **Prüfung im Container:**
  ```bash
  docker compose exec ws-ipam python3 -c 'from icmplib import ping; print(ping("127.0.0.1", count=1, privileged=True).is_alive)'
  ```

### 7.4 `OS` oder `Tags` bleiben im Host-Info-Dialog leer (`-`)
* **Ursache:** Container wurde nicht neu gebaut, PVE-Sync wurde noch nicht ausgeführt oder die DB-Migration lief noch nicht.
* **Lösung:**
  1. `docker compose up -d --build` ausführen.
  2. In **Settings** einen PVE-Sync starten.
  3. Im Browser mit `Strg+F5` neu laden (Cache leeren).
  4. Bei LXC-Containern liefert Proxmox `ostype` aus der Config (z. B. `Debian`); falls leer, bleibt `-` als Fallback.

### 7.5 `Permission denied` beim Schreiben in `./data/ipam.db`
* **Ursache:** Falsche Verzeichnisrechte auf dem Host für `./data`.
* **Lösung:**
  ```bash
  ls -la /docker_volumes/ws-ipam/data
  chown -R root:root /docker_volumes/ws-ipam/data
  chmod -R 755 /docker_volumes/ws-ipam/data
  ```
  Danach `docker compose restart ws-ipam`.

### 7.6 Login funktioniert nicht / Session verliert sich sofort
* **Ursache:** `SESSION_SECRET` zu kurz, leer oder Sonderzeichen in `AUTH_PASSWORD` nicht in Anführungszeichen.
* **Lösung:** `AUTH_PASSWORD` und `SESSION_SECRET` in doppelte Anführungszeichen `"..."` setzen und Container neu starten (`docker compose up -d`).

### 7.7 Seite über `http://<SERVER-IP>:8080` nicht erreichbar
* **Prüfung:**
  ```bash
  curl -I http://127.0.0.1:8080/login
  ```
* Reagiert `curl` lokal mit `200` oder `302`, blockiert sehr wahrscheinlich die Host- oder Netzwerk-Firewall Port `8080/tcp`.