# Git-Commit & Server-Update (`ws-ipam`)

Diese Anleitung beschreibt den sauberen Ablauf fuer Aenderungen im Repository sowie das Ausrollen auf dem Server (`docker-test` bzw. Zielhost), ohne dass eine dort angepasste `docker-compose.yaml` bei Updates ueberschrieben oder zurueckgesetzt wird.

---

## 1. Lokaler Git-Workflow (Entwicklungsrechner)

### 1.1 Aenderungen pruefen
Vor dem Committen pruefen, welche Dateien geaendert oder neu hinzugekommen sind:

    git status
    git diff

### 1.2 Gezielte Dateien vormerken und committen
Nur die relevanten Dateien mit `git add` aufnehmen und eine aussagekraeftige Commit-Nachricht vergeben:

    git add app/database.py app/main.py app/templates/index.html app/templates/vlan_detail.html app/static/style.css docs/git-und-server-update.md
    git commit -m "feat(ipam): <kurze, praesize Beschreibung>"
    git push

---

## 2. Server-seitige `docker-compose.yaml` vor Updates schuetzen

Wenn auf dem Server im Projektverzeichnis eine eigene `docker-compose.yaml` liegt (z. B. mit eigenen Ports, Volumes oder Umgebungsvariablen), kann Git diese Datei lokal als „unveraendert zu ignorieren“ markieren (`--skip-worktree`). Dadurch blockiert sie keinen `git pull` und wird nicht ueberschrieben.

Einmalig auf dem Server im Repository-Verzeichnis ausfuehren:

    cd /docker_volumes/ws-ipam
    git update-index --skip-worktree docker-compose.yaml

Hinweis: Falls `docker-compose.yaml` im Repository nicht getrackt ist (sondern lokal angelegt wurde), taucht sie bei `git pull` ohnehin nicht als Konflikt auf; falls sie getrackt ist, schuetzt `--skip-worktree` deine lokale Server-Version.

Falls die lokale `docker-compose.yaml` spaeter doch einmal bewusst mit dem Repository abgeglichen werden soll:

    git update-index --no-skip-worktree docker-compose.yaml

---

## 3. Sauberes Update auf dem Server

### 3.1 Arbeitsverzeichnis sauber halten und neuen Stand ziehen
Auf dem Server ins Projektverzeichnis wechseln und den aktuellen Stand laden:

    cd /docker_volumes/ws-ipam
    git status
    git pull

Falls durch alte lokale Aenderungen an anderen getrackten Dateien ein Rebase-/Merge-Konflikt gemeldet wird und keine lokalen Code-Aenderungen behalten werden sollen:

    git reset --hard HEAD
    git pull

### 3.2 Container neu bauen und starten
Daten in `./data/ipam.db` bleiben erhalten; Schema-Anpassungen (wie `is_static`) zieht `init_db()` beim Start automatisch nach:

    docker compose up -d --build
    docker compose ps
    docker compose logs --tail=50

---

## 4. Kurze Funktionskontrolle nach dem Update

- Container laeuft (`Up` / `healthy`) und `docker compose logs` zeigt keine Start- oder Datenbankfehler.
- Weboberflaeche im Browser pruefen (Uebersicht, VLAN-Detailansicht, Modals, Filter, Scan- und Freigabe-Aktionen).