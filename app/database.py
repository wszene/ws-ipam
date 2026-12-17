from __future__ import annotations

import os
import sqlite3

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


def init_db() -> None:
    """Initialisiert Tabellen, Schema-Migrationen und Standard-Einstellungen."""
    conn = get_connection()
    cur = conn.cursor()

    # Tabelle für VLANs bzw. überwachte IP-Bereiche
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS vlans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            vlan_id INTEGER,
            cidr TEXT NOT NULL,
            dns_servers TEXT NOT NULL DEFAULT ''
        )
        """
    )
    _ensure_column(conn, "vlans", "dns_servers", "TEXT NOT NULL DEFAULT ''")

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
    _ensure_column(conn, "ips", "patch_panel", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(conn, "ips", "switch_port", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(conn, "ips", "switch_name", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(conn, "ips", "cable_label", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(conn, "ips", "last_seen", "TEXT")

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
