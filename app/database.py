from __future__ import annotations

import os
import sqlite3
from typing import Iterable

# Pfad zur SQLite-Datenbankdatei (standardmäßig im persistenten ./data-Verzeichnis)
DB_PATH = os.getenv("DB_PATH", "./data/ipam.db")


def get_connection() -> sqlite3.Connection:
    """Öffnet eine SQLite-Verbindung mit Row-Zugriff und aktivierten Foreign Keys."""
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _ensure_column(
    conn: sqlite3.Connection, table: str, column: str, definition: str
) -> None:
    """Fügt eine fehlende Spalte bei bestehenden Tabellen nachträglich hinzu."""
    cols = {
        row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()
    }
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def normalize_mac(mac: str | None) -> str:
    """Normalisiert MAC-Adressen auf Kleinschreibung mit Doppelpunkten."""
    if not mac:
        return ""
    cleaned = "".join(ch for ch in mac.strip().lower() if ch.isalnum())
    if len(cleaned) != 12:
        return mac.strip().lower()
    return ":".join(cleaned[i : i + 2] for i in range(0, 12, 2))


def init_db() -> None:
    """Initialisiert Tabellen, Schema-Migrationen und Standard-Einstellungen."""
    conn = get_connection()
    cur = conn.cursor()

    # Tabelle für VLANs bzw. überwachte IP-Bereiche
    # scan_interval_seconds / max_fail_count: NULL/0 = globalen Standard aus settings nutzen
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS vlans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            vlan_id INTEGER,
            cidr TEXT NOT NULL,
            dns_servers TEXT NOT NULL DEFAULT '',
            pve_enabled INTEGER NOT NULL DEFAULT 0,
            pve_cluster_id INTEGER,
            scan_interval_seconds INTEGER,
            max_fail_count INTEGER,
            last_scan TEXT
        )
        """
    )
    _ensure_column(conn, "vlans", "dns_servers", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(conn, "vlans", "pve_enabled", "INTEGER NOT NULL DEFAULT 0")
    _ensure_column(conn, "vlans", "pve_cluster_id", "INTEGER")
    _ensure_column(conn, "vlans", "scan_interval_seconds", "INTEGER")
    _ensure_column(conn, "vlans", "max_fail_count", "INTEGER")
    _ensure_column(conn, "vlans", "last_scan", "TEXT")

    # Tabelle für einzelne IP-Adressen, Scan-Status, DNS, MAC und Verkabelungsdaten
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS ips (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            vlan_id INTEGER NOT NULL,
            ip TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'frei',
            fail_count INTEGER NOT NULL DEFAULT 0,
            is_static INTEGER NOT NULL DEFAULT 0,
            mac_address TEXT NOT NULL DEFAULT '',
            dns_hostname TEXT NOT NULL DEFAULT '',
            custom_hostname TEXT NOT NULL DEFAULT '',
            note TEXT NOT NULL DEFAULT '',
            reservation_note INTEGER NOT NULL DEFAULT 0,
            patch_panel TEXT NOT NULL DEFAULT '',
            switch_port TEXT NOT NULL DEFAULT '',
            switch_name TEXT NOT NULL DEFAULT '',
            cable_label TEXT NOT NULL DEFAULT '',
            last_seen TEXT,
            UNIQUE(vlan_id, ip),
            FOREIGN KEY (vlan_id) REFERENCES vlans(id) ON DELETE CASCADE
        )
        """
    )
    _ensure_column(conn, "ips", "is_static", "INTEGER NOT NULL DEFAULT 0")
    _ensure_column(conn, "ips", "mac_address", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(conn, "ips", "custom_hostname", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(conn, "ips", "note", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(conn, "ips", "reservation_note", "INTEGER NOT NULL DEFAULT 0")
    _ensure_column(conn, "ips", "patch_panel", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(conn, "ips", "switch_port", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(conn, "ips", "switch_name", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(conn, "ips", "cable_label", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(conn, "ips", "last_seen", "TEXT")

    # Proxmox-VE-Cluster (Settings: mehrere Cluster mit jeweils eigenem API-Token)
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS pve_clusters (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            base_url TEXT NOT NULL,
            api_token_id TEXT NOT NULL,
            api_token_secret TEXT NOT NULL,
            verify_ssl INTEGER NOT NULL DEFAULT 0,
            timeout_seconds INTEGER NOT NULL DEFAULT 10,
            enabled INTEGER NOT NULL DEFAULT 1,
            last_synced_at TEXT,
            last_error TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    _ensure_column(conn, "pve_clusters", "verify_ssl", "INTEGER NOT NULL DEFAULT 0")
    _ensure_column(
        conn, "pve_clusters", "timeout_seconds", "INTEGER NOT NULL DEFAULT 10"
    )
    _ensure_column(conn, "pve_clusters", "enabled", "INTEGER NOT NULL DEFAULT 1")
    _ensure_column(conn, "pve_clusters", "last_synced_at", "TEXT")
    _ensure_column(conn, "pve_clusters", "last_error", "TEXT")
    _ensure_column(
        conn, "pve_clusters", "created_at", "TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP"
    )
    _ensure_column(
        conn, "pve_clusters", "updated_at", "TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP"
    )

    # Inventar-Cache für VMs (qemu) und Container (lxc) pro PVE-Cluster
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS pve_guests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cluster_id INTEGER NOT NULL,
            node TEXT NOT NULL,
            guest_type TEXT NOT NULL CHECK (guest_type IN ('qemu', 'lxc')),
            vmid INTEGER NOT NULL,
            name TEXT NOT NULL DEFAULT '',
            os TEXT NOT NULL DEFAULT '',
            tags TEXT NOT NULL DEFAULT '',
            notes TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT '',
            last_synced_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(cluster_id, guest_type, vmid),
            FOREIGN KEY (cluster_id) REFERENCES pve_clusters(id) ON DELETE CASCADE
        )
        """
    )
    _ensure_column(conn, "pve_guests", "os", "TEXT NOT NULL DEFAULT ''")

    # 1:n-Schnittstellentabelle für Multi-NIC / Multi-IP über VLAN-Grenzen hinweg
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS pve_guest_interfaces (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            guest_id INTEGER NOT NULL,
            interface_name TEXT NOT NULL DEFAULT '',
            mac_address TEXT NOT NULL DEFAULT '',
            ip_address TEXT NOT NULL DEFAULT '',
            source TEXT NOT NULL DEFAULT '',
            UNIQUE(guest_id, interface_name, mac_address, ip_address),
            FOREIGN KEY (guest_id) REFERENCES pve_guests(id) ON DELETE CASCADE
        )
        """
    )

    # Indexe für schnellen Abgleich beim IP-Scan, Scheduler und bei Multi-NIC-Auswertungen
    cur.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_vlans_pve_cluster
        ON vlans (pve_cluster_id)
        """
    )
    cur.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_vlans_last_scan
        ON vlans (last_scan)
        """
    )
    cur.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_pve_guests_cluster_vmid
        ON pve_guests (cluster_id, vmid)
        """
    )
    cur.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_pve_iface_ip
        ON pve_guest_interfaces (ip_address)
        """
    )
    cur.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_pve_iface_mac
        ON pve_guest_interfaces (mac_address)
        """
    )

    # Schlüssel-Wert-Tabelle für globale Anwendungseinstellungen
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL DEFAULT ''
        )
        """
    )
    cur.execute(
        "INSERT OR IGNORE INTO settings (key, value) VALUES ('dns_servers', '')"
    )
    cur.execute(
        "INSERT OR IGNORE INTO settings (key, value) VALUES ('app_title', 'ws-ipam')"
    )
    cur.execute(
        "INSERT OR IGNORE INTO settings (key, value) VALUES ('app_subtitle', 'Das WS-Home IPAM')"
    )
    cur.execute(
        "INSERT OR IGNORE INTO settings (key, value) VALUES ('default_dns_servers', '1.1.1.1, 9.9.9.9')"
    )
    conn.commit()
    conn.close()


def list_pve_clusters(only_enabled: bool = False) -> list[sqlite3.Row]:
    """Liefert konfigurierte PVE-Cluster geordnet nach Namen."""
    conn = get_connection()
    try:
        if only_enabled:
            rows = conn.execute(
                "SELECT * FROM pve_clusters WHERE enabled = 1 ORDER BY name COLLATE NOCASE"
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM pve_clusters ORDER BY name COLLATE NOCASE"
            ).fetchall()
        return list(rows)
    finally:
        conn.close()


def upsert_pve_guest(
    conn: sqlite3.Connection,
    *,
    cluster_id: int,
    node: str,
    guest_type: str,
    vmid: int,
    name: str,
    os_name: str = "",
    tags: str,
    notes: str,
    status: str,
    synced_at: str,
) -> int:
    """Legt einen PVE-Gast an oder aktualisiert ihn und gibt dessen guest_id zurück."""
    conn.execute(
        """
        INSERT INTO pve_guests (
            cluster_id, node, guest_type, vmid, name, os, tags, notes, status, last_synced_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(cluster_id, guest_type, vmid) DO UPDATE SET
            node = excluded.node,
            name = excluded.name,
            os = excluded.os,
            tags = excluded.tags,
            notes = excluded.notes,
            status = excluded.status,
            last_synced_at = excluded.last_synced_at
        """,
        (
            cluster_id,
            node,
            guest_type,
            vmid,
            name or "",
            os_name or "",
            tags or "",
            notes or "",
            status or "",
            synced_at,
        ),
    )
    row = conn.execute(
        """
        SELECT id FROM pve_guests
        WHERE cluster_id = ? AND guest_type = ? AND vmid = ?
        """,
        (cluster_id, guest_type, vmid),
    ).fetchone()
    return int(row["id"])


def replace_pve_guest_interfaces(
    conn: sqlite3.Connection,
    guest_id: int,
    interfaces: Iterable[tuple[str, str, str, str]],
) -> None:
    """Ersetzt die Interfaces eines PVE-Gastes atomar (interface_name, mac, ip, source)."""
    conn.execute("DELETE FROM pve_guest_interfaces WHERE guest_id = ?", (guest_id,))
    rows = []
    seen: set[tuple[str, str, str, str]] = set()
    for iface_name, mac, ip, source in interfaces:
        norm_mac = normalize_mac(mac)
        clean_ip = (ip or "").strip()
        clean_iface = (iface_name or "").strip()
        clean_source = (source or "").strip()
        key = (clean_iface, norm_mac, clean_ip, clean_source)
        if key in seen or (not norm_mac and not clean_ip):
            continue
        seen.add(key)
        rows.append((guest_id, clean_iface, norm_mac, clean_ip, clean_source))

    if rows:
        conn.executemany(
            """
            INSERT OR IGNORE INTO pve_guest_interfaces (
                guest_id, interface_name, mac_address, ip_address, source
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            rows,
        )


def find_pve_matches_for_ip(
    conn: sqlite3.Connection,
    ip: str,
    mac: str = "",
    cluster_id: int | None = None,
) -> list[sqlite3.Row]:
    """Sucht passende PVE-Gäste primär über IP und als Fallback über normalisierte MAC."""
    clean_ip = (ip or "").strip()
    norm_mac = normalize_mac(mac)

    params: list[object] = []
    where_parts: list[str] = []

    if clean_ip:
        where_parts.append("iface.ip_address = ?")
        params.append(clean_ip)
    if norm_mac:
        where_parts.append("iface.mac_address = ?")
        params.append(norm_mac)
    if not where_parts:
        return []

    sql = f"""
        SELECT
            g.id AS guest_id,
            g.cluster_id,
            c.name AS cluster_name,
            g.node,
            g.guest_type,
            g.vmid,
            g.name AS guest_name,
            g.os,
            g.tags,
            g.notes,
            g.status,
            g.last_synced_at,
            iface.interface_name,
            iface.mac_address,
            iface.ip_address,
            iface.source
        FROM pve_guest_interfaces iface
        JOIN pve_guests g ON g.id = iface.guest_id
        JOIN pve_clusters c ON c.id = g.cluster_id
        WHERE c.enabled = 1
          AND ({" OR ".join(where_parts)})
    """
    if cluster_id is not None:
        sql += " AND g.cluster_id = ?"
        params.append(cluster_id)

    sql += " ORDER BY c.name COLLATE NOCASE, g.vmid, iface.interface_name"
    return list(conn.execute(sql, params).fetchall())
