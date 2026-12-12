import asyncio
import ipaddress
import socket
from datetime import datetime, timezone
from icmplib import async_ping
from app.database import get_connection

MAX_FAILS = 5


def resolve_dns(ip_str: str) -> str:
    try:
        hostname, _, _ = socket.gethostbyaddr(ip_str)
        return hostname
    except (socket.herror, socket.gaierror, OSError):
        return ""


async def ping_host(ip_str: str) -> bool:
    try:
        res = await async_ping(ip_str, count=1, timeout=0.6, privileged=True)
        return res.is_alive
    except Exception:
        return False


def ensure_subnet_ips(vlan_row_id: int, cidr: str) -> None:
    network = ipaddress.ip_network(cidr, strict=False)
    conn = get_connection()
    cur = conn.cursor()

    for host in network.hosts():
        cur.execute(
            "INSERT OR IGNORE INTO ips (vlan_id, ip, status) VALUES (?, ?, 'frei')",
            (vlan_row_id, str(host)),
        )

    conn.commit()
    conn.close()


async def scan_vlan(vlan_id_db: int) -> None:
    conn = get_connection()
    cur = conn.cursor()
    vlan = cur.execute("SELECT * FROM vlans WHERE id = ?", (vlan_id_db,)).fetchone()
    if not vlan:
        conn.close()
        return

    ensure_subnet_ips(vlan["id"], vlan["cidr"])
    rows = cur.execute("SELECT * FROM ips WHERE vlan_id = ?", (vlan["id"],)).fetchall()
    conn.close()

    ip_list = [r["ip"] for r in rows]
    tasks = [ping_host(ip) for ip in ip_list]
    results = await asyncio.gather(*tasks)

    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    conn = get_connection()
    cur = conn.cursor()

    for row, is_alive in zip(rows, results):
        ip = row["ip"]
        status = row["status"]
        fail_count = row["fail_count"]
        dns_hostname = row["dns_hostname"]

        if is_alive:
            if not dns_hostname:
                dns_hostname = await asyncio.to_thread(resolve_dns, ip)
            cur.execute(
                """
                UPDATE ips
                SET status = 'belegt',
                    fail_count = 0,
                    dns_hostname = ?,
                    last_seen = ?
                WHERE id = ?
                """,
                (dns_hostname, now_str, row["id"]),
            )
        else:
            if status == "belegt":
                new_fails = fail_count + 1
                new_status = "nicht_erreichbar" if new_fails >= MAX_FAILS else "belegt"
                cur.execute(
                    """
                    UPDATE ips
                    SET fail_count = ?,
                        status = ?
                    WHERE id = ?
                    """,
                    (new_fails, new_status, row["id"]),
                )
            elif status == "nicht_erreichbar":
                cur.execute(
                    "UPDATE ips SET fail_count = ? WHERE id = ?",
                    (fail_count + 1, row["id"]),
                )

    conn.commit()
    conn.close()


async def scan_all_vlans() -> None:
    conn = get_connection()
    vlans = conn.execute("SELECT id FROM vlans").fetchall()
    conn.close()

    for v in vlans:
        await scan_vlan(v["id"])
