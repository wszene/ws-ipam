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

    resp_id, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", resp[:12])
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
