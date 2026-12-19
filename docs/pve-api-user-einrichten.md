# Proxmox VE: Nur-lesenden API-User & Token für `ws-ipam` anlegen

Diese Anleitung beschreibt, wie du auf einem **Proxmox VE Cluster** (PVE) einen dedizierten, ausschließlich lesenden API-User sowie ein API-Token für den Abgleich mit `ws-ipam` einrichtest.

## Voraussetzungen

- Zugriff auf das Web-UI eines Cluster-Nodes (`https://<pve-node-ip>:8006`) als `root@pam` oder Administrator.
- Netzwerkzugang von `ws-ipam` auf Port `8006` des jeweiligen Clusters.
- Auf den VMs/LXCs läuft idealerweise der **QEMU Guest Agent** (bei VMs) bzw. sind die Netzwerk-Interfaces sauber konfiguriert, damit IPs zuverlässig erkannt werden.

## Schritt 1: API-User anlegen

1. Im Proxmox-Web-UI links auf **Datacenter** klicken.
2. Unter **Permissions** auf **Users** wechseln und **Add** wählen.
3. Folgende Felder ausfüllen:
   - **User name:** z. B. `ws-ipam`
   - **Realm:** `pve` (empfohlen für reine API-Zugänge ohne OS-/PAM-Konto; alternativ `pam`)
   - **Expire:** `never`
   - **Enabled:** aktiviert
   - **Comment:** `Read-only API user for ws-ipam`
4. Mit **Add** speichern.

*Prüfung:* Der Benutzer `ws-ipam@pve` erscheint in der Liste unter **Users**.

## Schritt 2: Rolle `PVEAuditor` auf `/` zuweisen

1. Unter **Datacenter → Permissions** auf **Permissions** wechseln.
2. Auf **Add → User Permission** klicken.
3. Folgende Werte setzen:
   - **Path:** `/`
   - **User:** `ws-ipam@pve`
   - **Role:** `PVEAuditor`
   - **Propagate** `Hacken setzten`
4. Mit **Add** speichern.

*Prüfung:* In der Berechtigungstabelle steht der Eintrag für Pfad `/`, Benutzer `ws-ipam@pve` und Rolle `PVEAuditor`.

## Schritt 3: API-Token erstellen

1. Unter **Datacenter → Permissions** auf **API Tokens** wechseln.
2. Auf **Add** klicken.
3. Folgende Werte setzen:
   - **User:** `ws-ipam@pve`
   - **Token ID:** z. B. `ipam-sync`
   - **Expire:** `never`
   - **Privilege Separation:**
     - **Aktiviert (empfohlen, wenn du Berechtigungen feingranular trennen willst):** Du musst dem Token `ws-ipam@pve!ipam-sync` unter **Permissions → Add → API Token Permission** ebenfalls die Rolle `PVEAuditor` auf `/` zuweisen.
     - **Deaktiviert:** Das Token erbt direkt die Leserechte von `ws-ipam@pve`.
  - **Comment:** `Read-only API for ws-ipam`
4. Mit **Add** erstellen.
5. **Secret sofort kopieren und sicher ablegen** – Proxmox zeigt den Token-Secret-Wert nur einmal an.

*Prüfung:* Die Token-ID `ws-ipam@pve!ipam-sync` ist in **API Tokens** gelistet.

## Schritt 4: Testabfrage (optional, vor dem Eintragen in `ws-ipam`)

Mit `curl` lässt sich der lesende Zugriff direkt prüfen (bei Self-Signed-Zertifikaten `-k` verwenden):

```bash
curl -k -sS \
  -H 'Authorization: PVEAPIToken=ws-ipam@pve!ipam-sync=<DEIN_SECRET>' \
  "https://<pve-node-ip>:8006/api2/json/version"
```

## Hinweise für Multi-Cluster & Multi-NIC

- Für jeden weiteren Proxmox-Cluster diesen Ablauf mit eigenem User/Token wiederholen, damit Zugangsdaten sauber getrennt bleiben.
- Da ein reiner PVEAuditor-Token keine Schreib- oder Steueraktionen ausführt (kein Starten, Stoppen, Ändern oder Löschen von VMs/LXCs), ist das Risiko bei einem geleakten Token auf Inventar- und Statusdaten begrenzt.