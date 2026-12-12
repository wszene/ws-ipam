import os
import sqlite3

DB_PATH = os.getenv("DB_PATH", "./data/ipam.db")


def get_connection() -> sqlite3.Connection:
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS vlans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            vlan_id INTEGER,
            cidr TEXT NOT NULL UNIQUE
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS ips (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            vlan_id INTEGER NOT NULL,
            ip TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'frei',
            fail_count INTEGER NOT NULL DEFAULT 0,
            dns_hostname TEXT NOT NULL DEFAULT '',
            custom_hostname TEXT NOT NULL DEFAULT '',
            note TEXT NOT NULL DEFAULT '',
            last_seen TEXT,
            UNIQUE(vlan_id, ip),
            FOREIGN KEY (vlan_id) REFERENCES vlans(id) ON DELETE CASCADE
        )
        """
    )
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
    conn.commit()
    conn.close()
