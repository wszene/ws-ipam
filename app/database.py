import sqlite3
from pathlib import Path

DB_PATH = Path("/app/data/ipam.db")


def get_connection() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    conn = get_connection()
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS vlans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            vlan_id INTEGER,
            cidr TEXT NOT NULL UNIQUE
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS ips (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            vlan_id INTEGER NOT NULL,
            ip TEXT NOT NULL UNIQUE,
            status TEXT NOT NULL DEFAULT 'frei',
            fail_count INTEGER NOT NULL DEFAULT 0,
            dns_hostname TEXT DEFAULT '',
            custom_hostname TEXT DEFAULT '',
            note TEXT DEFAULT '',
            last_seen TEXT DEFAULT '',
            FOREIGN KEY (vlan_id) REFERENCES vlans(id) ON DELETE CASCADE
        )
    """)

    conn.commit()
    conn.close()
