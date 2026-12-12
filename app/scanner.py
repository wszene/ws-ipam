import asyncio
import ipaddress
import os
import random
import socket
import struct
from datetime import datetime, timezone
from icmplib import async_ping
from app.database import get_connection

MAX_FAILS = int(os.getenv("MAX_FAILS", "5"))
PING_TIMEOUT = float(os.getenv("PING_TIMEOUT", "1.0"))
PING_CONCURRENCY = int(os.getenv("PING_CONCURRENCY", "64"))


def get_configured_dns_servers() -> list[str]:
    conn = get_connection()
    row = conn.execute(
        "SELECT value FROM settings WHERE key = 'dns_servers'"
    ).fetchone()
    conn.close()
    if not row or not row["value"]:
        return []
    raw = row["value"].replace(",", "\n")
    servers = []
    for part in raw.splitlines():
        item = part.strip()
        if item and item not in servers:
            servers.append(item)
    return servers


def _encode_dns_name(name: str) -> bytes:
    parts = [p.encode("ascii") for p in name.strip(".").split(".") if p]
    out = bytearray()
    for p in parts:
        out.append(len(p))
        out.extend(p)
    out.append(0)
    return bytes(out)


def _decode_dns_name(packet: bytes, offset: int) -> tuple[str, int]:
    labels = []
    jumped = False
    jump_end = offset
    seen_offsets = set()

    while offset < len(packet):
        if offset in seen_offsets:
            break
        seen_offsets.add(offset)
        length = packet[offset]
        if length == 0:
            if not jumped:
                jump_end = offset + 1
            offset += 1
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(packet):
                break
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            if not jumped:
                jump_end = offset + 2
            offset = pointer
            jumped = True
        else:
            offset += 1
            labels.append(
                packet[offset : offset + length].decode("ascii", errors="ignore")
            )
            offset += length

    return ".".join(lbl for lbl in labels if lbl), (jump_end if jumped else offset)


def _query_ptr_udp(ip_str: str, dns_server: str, timeout: float = 1.0) -> str:
    try:
        rev_name = ipaddress.ip_address(ip_str).reverse_pointer
    except ValueError:
        return ""

    txid = random.randint(0, 0xFFFF)
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    question = _encode_dns_name(rev_name) + struct.pack(
        "!HH", 12, 1
    )  # QTYPE=PTR (12), QCLASS=IN (1)
    packet = header + question

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (dns_server, 53))
        resp, _ = sock.recvfrom(1500)
    except OSError:
        return ""
    finally:
        sock.close()

    if len(resp) < 12:
        return ""

    resp_id, _, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", resp[:12])
    if resp_id != txid or ancount == 0:
        return ""

    pos = 12
    for _ in range(qdcount):
        _, pos = _decode_dns_name(resp, pos)
        pos += 4

    for _ in range(ancount):
        if pos >= len(resp):
            break
        _, pos = _decode_dns_name(resp, pos)
        if pos + 10 > len(resp):
            break
        rtype, rclass, _, rdlength = struct.unpack("!HHIH", resp[pos : pos + 10])
        pos += 10
        rdata_end = pos + rdlength
        if rtype == 12 and rclass == 1 and rdata_end <= len(resp):
            hostname, _ = _decode_dns_name(resp, pos)
            if hostname:
                return hostname.rstrip(".")
        pos = rdata_end

    return ""


async def resolve_ptr(ip_str: str, dns_servers: list[str]) -> str:
    if dns_servers:
        for server in dns_servers:
            name = await asyncio.to_thread(_query_ptr_udp, ip_str, server, 0.8)
            if name:
                return name
        return ""

    try:
        host, _, _ = await asyncio.to_thread(socket.gethostbyaddr, ip_str)
        return host or ""
    except OSError:
        return ""


def ensure_subnet_ips(vlan_id: int, cidr: str) -> None:
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return

    hosts = [str(ip) for ip in network.hosts()]
    if not hosts and network.num_addresses == 1:
        hosts = [str(network.network_address)]

    conn = get_connection()
    cur = conn.cursor()
    cur.executemany(
        "INSERT OR IGNORE INTO ips (vlan_id, ip) VALUES (?, ?)",
        [(vlan_id, ip_str) for ip_str in hosts],
    )
    conn.commit()
    conn.close()


async def _ping_one(ip_str: str, sem: asyncio.Semaphore) -> tuple[str, bool]:
    async with sem:
        try:
            res = await async_ping(
                ip_str, count=1, timeout=PING_TIMEOUT, privileged=False
            )
            return ip_str, bool(res.is_alive)
        except Exception:
            return ip_str, False


async def scan_vlan(vlan_id: int) -> None:
    conn = get_connection()
    vlan = conn.execute("SELECT * FROM vlans WHERE id = ?", (vlan_id,)).fetchone()
    if not vlan:
        conn.close()
        return

    ensure_subnet_ips(vlan["id"], vlan["cidr"])
    rows = conn.execute(
        "SELECT * FROM ips WHERE vlan_id = ?",
        (vlan["id"],),
    ).fetchall()
    conn.close()

    if not rows:
        return

    dns_servers = get_configured_dns_servers()
    sem = asyncio.Semaphore(PING_CONCURRENCY)
    ping_results = dict(await asyncio.gather(*[_ping_one(r["ip"], sem) for r in rows]))

    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    updates = []

    for r in rows:
        ip_str = r["ip"]
        alive = ping_results.get(ip_str, False)
        ptr_name = await resolve_ptr(ip_str, dns_servers)
        new_dns = ptr_name if ptr_name else (r["dns_hostname"] or "")

        if alive:
            updates.append(("belegt", 0, new_dns, now_str, r["id"]))
        else:
            fails = (r["fail_count"] or 0) + 1
            if r["status"] == "belegt":
                new_status = "nicht_erreichbar" if fails >= MAX_FAILS else "belegt"
            elif r["status"] == "nicht_erreichbar":
                new_status = "nicht_erreichbar"
            else:
                new_status = "frei"
                fails = 0
            updates.append((new_status, fails, new_dns, r["last_seen"], r["id"]))

    conn = get_connection()
    conn.executemany(
        """
        UPDATE ips
        SET status = ?, fail_count = ?, dns_hostname = ?, last_seen = ?
        WHERE id = ?
        """,
        updates,
    )
    conn.commit()
    conn.close()


async def scan_all_vlans() -> None:
    conn = get_connection()
    vlans = conn.execute("SELECT id FROM vlans").fetchall()
    conn.close()

    for v in vlans:
        await scan_vlan(v["id"])
