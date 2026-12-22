from __future__ import annotations

import asyncio
from html import unescape
import ipaddress
import os
import random
import re
import socket
import struct
from datetime import datetime, timezone
from typing import Any

from icmplib import async_ping

from app.database import get_connection

# Standardwerte und Limits für ICMP-Pings, Parallelität und Fehlerzähler
DEFAULT_DNS_SERVERS = ["1.1.1.1", "9.9.9.9"]
PING_TIMEOUT = float(os.getenv("PING_TIMEOUT", "1.0"))
PING_CONCURRENCY = int(os.getenv("PING_CONCURRENCY", "64"))
MAX_FAIL_COUNT = int(os.getenv("MAX_FAIL_COUNT", "5"))
MAX_TARGET_HOSTS = 4096
MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", re.IGNORECASE)

PVE_NOTE_MAX_LINES = int(os.getenv("PVE_NOTE_MAX_LINES", "10"))
PVE_NOTE_MAX_LEN = int(os.getenv("PVE_NOTE_MAX_LEN", "500"))

_IGNORED_IFACE_PREFIXES = (
    "docker0",
    "br-",
    "veth",
    "lo",
    "virbr",
    "tap",
    "fwbr",
    "fwpr",
    "fwln",
)
_SECRET_VALUE_RE = re.compile(
    r"(?i)\b(pass(wort|word)?|secret|token|api[-_]?key|pwd)\b|-\s*D-load|\S+@\S+\s*-\s*\S+"
)
_SEPARATOR_LINE_RE = re.compile(r"^[-=*_~]{3,}$")
_SOURCE_RANK = {"agent": 3, "lxc_status": 2, "config": 1}


def parse_dns_list(raw: str | None) -> list[str]:
    """Zerlegt DNS-Angaben (Komma, Semikolon oder Zeilenumbruch) in eine bereinigte Liste."""
    if not raw:
        return []
    parts = [
        p.strip() for p in str(raw).replace(";", ",").replace("\n", ",").split(",")
    ]
    return [p for p in parts if p]


def get_default_dns_servers(override_defaults: list[str] | None = None) -> list[str]:
    """Ermittelt die Fallback-DNS-Server aus Argument, DB-Einstellungen oder Standardwerten."""
    if override_defaults is not None:
        cleaned = parse_dns_list(",".join(override_defaults))
        if cleaned:
            return cleaned

    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT value FROM settings WHERE key = 'default_dns_servers'"
        ).fetchone()
    finally:
        conn.close()

    configured_defaults = parse_dns_list(row["value"] if row else "")
    return configured_defaults or list(DEFAULT_DNS_SERVERS)


def get_configured_dns_servers(
    vlan_dns_raw: str | None = None,
    default_dns_servers: list[str] | None = None,
) -> list[str]:
    """Wählt die DNS-Server für ein VLAN aus: VLAN-spezifisch -> global -> Standard."""
    vlan_servers = parse_dns_list(vlan_dns_raw)
    if vlan_servers:
        return vlan_servers

    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT value FROM settings WHERE key = 'dns_servers'"
        ).fetchone()
    finally:
        conn.close()

    global_servers = parse_dns_list(row["value"] if row else "")
    if global_servers:
        return global_servers

    return get_default_dns_servers(default_dns_servers)


def get_max_fail_count() -> int:
    """Liest den globalen Schwellenwert für aufeinanderfolgende Fehlversuche bis 'nicht_erreichbar'."""
    fallback = max(1, MAX_FAIL_COUNT)
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT value FROM settings WHERE key = 'max_fail_count'"
        ).fetchone()
    finally:
        conn.close()

    if not row or row["value"] is None:
        return fallback
    try:
        val = int(str(row["value"]).strip())
    except ValueError:
        return fallback
    return max(1, min(100, val))


def get_global_scan_interval_seconds() -> int:
    """Liest das globale Hintergrund-Scan-Intervall in Sekunden aus den Settings."""
    fallback = max(10, int(os.getenv("BACKGROUND_SCAN_INTERVAL", "300")))
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT value FROM settings WHERE key = 'scan_interval_seconds'"
        ).fetchone()
    finally:
        conn.close()

    if not row or row["value"] is None:
        return fallback
    try:
        val = int(str(row["value"]).strip())
    except ValueError:
        return fallback
    return max(10, min(86400, val))


def _vlan_table_columns(conn: Any) -> set[str]:
    """Liefert die vorhandenen Spaltennamen der Tabelle vlans."""
    return {row["name"] for row in conn.execute("PRAGMA table_info(vlans)").fetchall()}


def _update_vlan_last_scan(vlan_id: int, iso_timestamp: str) -> None:
    """Aktualisiert den last_scan-Zeitstempel eines VLANs (inkl. Spalten-Fallback)."""
    conn = get_connection()
    try:
        cols = _vlan_table_columns(conn)
        if "last_scan" not in cols:
            conn.execute("ALTER TABLE vlans ADD COLUMN last_scan TEXT")
        conn.execute(
            "UPDATE vlans SET last_scan = ? WHERE id = ?",
            (iso_timestamp, vlan_id),
        )
        conn.commit()
    finally:
        conn.close()


def _parse_iso_timestamp(raw_iso: str | None) -> datetime | None:
    """Wandelt einen ISO-Zeitstempel in ein tz-aware UTC-Datetime-Objekt um."""
    if not raw_iso:
        return None
    cleaned = str(raw_iso).strip()
    if not cleaned:
        return None
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def is_vlan_scan_due(
    last_scan_iso: str | None,
    effective_interval_seconds: int,
    now_utc: datetime | None = None,
) -> bool:
    """Prüft, ob ein VLAN anhand seines effektiven Scan-Intervalls für den Hintergrund-Scan fällig ist."""
    last_dt = _parse_iso_timestamp(last_scan_iso)
    if last_dt is None:
        return True
    current = now_utc or datetime.now(timezone.utc)
    elapsed = (current - last_dt).total_seconds()
    return elapsed >= max(10, int(effective_interval_seconds))


def _normalize_mac(value: str | None) -> str:
    cleaned = (value or "").strip().lower()
    return cleaned if MAC_RE.match(cleaned) else ""


def _sanitize_pve_note(
    raw_notes: str | None,
    max_lines: int = PVE_NOTE_MAX_LINES,
    max_len: int = PVE_NOTE_MAX_LEN,
) -> str:
    """Bereinigt PVE-Notizen (HTML oder Klartext) zeilenweise ohne Trennlinien und Credentials."""
    if not raw_notes:
        return ""

    has_html = bool(re.search(r"<[a-zA-Z][^>]*>", raw_notes))
    if has_html:
        headings = re.findall(
            r"<h[1-3][^>]*>(.*?)</h[1-3]>", raw_notes, flags=re.I | re.S
        )
        source_text = "\n".join(headings) if headings else raw_notes
        normalized = re.sub(r"(?i)<br\s*/?>|</(p|div|li|tr|hr)>", "\n", source_text)
        normalized = re.sub(r"<[^>]+>", " ", normalized)
    else:
        normalized = raw_notes

    normalized = unescape(normalized)

    lines: list[str] = []
    for raw_line in normalized.splitlines():
        cleaned = " ".join(raw_line.split()).strip()
        if not cleaned or _SEPARATOR_LINE_RE.match(cleaned):
            continue
        if _SECRET_VALUE_RE.search(cleaned):
            continue
        if cleaned not in lines:
            lines.append(cleaned)
        if len(lines) >= max(1, max_lines):
            break

    if not lines:
        return ""

    summary = "\n".join(lines)
    if len(summary) > max_len:
        summary = summary[: max_len - 1].rstrip() + "…"
    return summary


def _get_vlan_pve_config(conn: Any, vlan_id: int) -> tuple[bool, int | None, str]:
    """Liest pve_enabled, pve_cluster_id und cidr sicher (auch bei älterem Schema)."""
    cols = _vlan_table_columns(conn)
    has_enabled = "pve_enabled" in cols
    has_cluster = "pve_cluster_id" in cols
    select_cols = ["cidr"]
    if has_enabled:
        select_cols.append("pve_enabled")
    if has_cluster:
        select_cols.append("pve_cluster_id")

    row = conn.execute(
        f"SELECT {', '.join(select_cols)} FROM vlans WHERE id = ?",
        (vlan_id,),
    ).fetchone()
    if not row:
        return False, None, ""
    enabled = bool(row["pve_enabled"]) if has_enabled else False
    cluster_id = row["pve_cluster_id"] if has_cluster else None
    cidr = row["cidr"] or ""
    return enabled, cluster_id, cidr


def apply_pve_enrichment(vlan_id: int, cidr_or_range: str) -> int:
    """Ergänzt leere MAC-Adressen, bereinigte PVE-Notizen und is_static=1 aus dem PVE-Cache."""
    conn = get_connection()
    try:
        tables = {
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        if not {"pve_clusters", "pve_guests", "pve_guest_interfaces"}.issubset(tables):
            return 0

        guest_cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(pve_guests)").fetchall()
        }
        os_col_sql = "g.os," if "os" in guest_cols else "'' AS os,"

        enabled, cluster_id, db_cidr = _get_vlan_pve_config(conn, vlan_id)
        if not enabled:
            return 0

        cidr_str = (cidr_or_range or db_cidr or "").strip()
        network = None
        if cidr_str and "/" in cidr_str:
            try:
                network = ipaddress.ip_network(cidr_str, strict=False)
            except ValueError:
                network = None

        where_sql = "c.enabled = 1"
        params: list[Any] = []
        if cluster_id is not None:
            where_sql += " AND c.id = ?"
            params.append(cluster_id)

        rows = conn.execute(
            f"""
            SELECT
                g.vmid,
                g.guest_type,
                g.name AS guest_name,
                {os_col_sql}
                g.node,
                g.tags,
                g.notes,
                i.interface_name,
                i.mac_address,
                i.ip_address,
                i.source
            FROM pve_guest_interfaces i
            JOIN pve_guests g ON g.id = i.guest_id
            JOIN pve_clusters c ON c.id = g.cluster_id
            WHERE {where_sql}
            """,
            params,
        ).fetchall()

        if not rows:
            return 0

        by_ip: dict[str, Any] = {}
        by_mac: dict[str, Any] = {}

        for r in rows:
            iface = (r["interface_name"] or "").strip().lower()
            if iface.startswith(_IGNORED_IFACE_PREFIXES):
                continue

            ip_str = (r["ip_address"] or "").strip()
            mac_str = _normalize_mac(r["mac_address"])
            rank = _SOURCE_RANK.get((r["source"] or "").lower(), 0)

            valid_ip = ""
            if ip_str:
                try:
                    ip_obj = ipaddress.ip_address(ip_str)
                    if network is None or ip_obj in network:
                        valid_ip = str(ip_obj)
                except ValueError:
                    valid_ip = ""

            if valid_ip and (
                valid_ip not in by_ip
                or rank
                >= _SOURCE_RANK.get((by_ip[valid_ip]["source"] or "").lower(), 0)
            ):
                by_ip[valid_ip] = r

            if mac_str and (
                mac_str not in by_mac
                or rank
                >= _SOURCE_RANK.get((by_mac[mac_str]["source"] or "").lower(), 0)
            ):
                by_mac[mac_str] = r

        ip_cols = {
            row["name"] for row in conn.execute("PRAGMA table_info(ips)").fetchall()
        }
        has_static = "is_static" in ip_cols
        select_static = ", is_static" if has_static else ""

        ip_rows = conn.execute(
            f"SELECT id, ip, mac_address, note{select_static} FROM ips WHERE vlan_id = ?",
            (vlan_id,),
        ).fetchall()

        updated = 0
        for ip_row in ip_rows:
            ip_str = (ip_row["ip"] or "").strip()
            raw_cur_mac = (ip_row["mac_address"] or "").strip().lower()
            cur_mac = _normalize_mac(raw_cur_mac)
            cur_note = (ip_row["note"] or "").strip()
            cur_static = int(ip_row["is_static"] or 0) if has_static else 1

            match = by_ip.get(ip_str) or (by_mac.get(cur_mac) if cur_mac else None)
            if not match:
                continue

            new_mac = cur_mac or _normalize_mac(match["mac_address"])
            pve_note = _sanitize_pve_note(match["notes"])

            is_auto_pve_note = cur_note.startswith(
                ("PVE LXC ", "PVE QEMU ", "PVE GUEST ")
            )
            if not cur_note or is_auto_pve_note:
                new_note = pve_note
            else:
                new_note = cur_note

            new_static = 1
            mac_changed = new_mac != raw_cur_mac
            note_changed = new_note != cur_note
            static_changed = has_static and cur_static != new_static

            if mac_changed or note_changed or static_changed:
                if has_static:
                    conn.execute(
                        "UPDATE ips SET mac_address = ?, note = ?, is_static = ? WHERE id = ?",
                        (new_mac, new_note, new_static, ip_row["id"]),
                    )
                else:
                    conn.execute(
                        "UPDATE ips SET mac_address = ?, note = ? WHERE id = ?",
                        (new_mac, new_note, ip_row["id"]),
                    )
                updated += 1

        if updated:
            conn.commit()
        return updated
    finally:
        conn.close()


def parse_target_ips(target_spec: str) -> tuple[str, list[str]]:
    """
    Akzeptiert entweder:
    - CIDR-Netz: z. B. '192.168.50.0/24'
    - IP-Bereich: z. B. '192.168.5.10-192.168.5.30' oder '192.168.5.10 - 192.168.5.30'
    Gibt (normalisierte_bezeichnung, listevon_ip_strings) zurück.
    """
    cleaned = target_spec.strip()
    if not cleaned:
        raise ValueError("Zielbereich oder CIDR darf nicht leer sein.")

    if "-" in cleaned and "/" not in cleaned:
        parts = [p.strip() for p in cleaned.split("-", 1)]
        if len(parts) != 2:
            raise ValueError(f"Ungültiger IP-Bereich: {cleaned}")
        start_ip = ipaddress.ip_address(parts[0])
        end_ip = ipaddress.ip_address(parts[1])
        if start_ip.version != end_ip.version:
            raise ValueError("Start- und End-IP müssen dieselbe IP-Version haben.")
        if int(end_ip) < int(start_ip):
            raise ValueError("End-IP darf nicht kleiner als Start-IP sein.")
        count = int(end_ip) - int(start_ip) + 1
        if count > MAX_TARGET_HOSTS:
            raise ValueError(
                f"Bereich ist zu groß (maximal {MAX_TARGET_HOSTS} IPs pro Eintrag)."
            )
        ips = [
            str(ipaddress.ip_address(val))
            for val in range(int(start_ip), int(end_ip) + 1)
        ]
        return f"{start_ip}-{end_ip}", ips

    network = ipaddress.ip_network(cleaned, strict=False)
    hosts = [str(ip) for ip in network.hosts()]
    if not hosts:
        hosts = [str(network.network_address)]
    if len(hosts) > MAX_TARGET_HOSTS:
        raise ValueError(
            f"Subnetz ist zu groß (maximal {MAX_TARGET_HOSTS} Hosts pro Eintrag)."
        )
    return str(network), hosts


# --- Eigener schlanker DNS-PTR-Resolver über UDP ---


def _encode_dns_name(name: str) -> bytes:
    """Kodiert einen Domain- bzw. Reverse-DNS-Namen im DNS-Wire-Format."""
    parts = [p for p in name.strip(".").split(".") if p]
    out = bytearray()
    for part in parts:
        raw = part.encode("ascii", errors="ignore")
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out)


def _decode_dns_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Dekodiert einen DNS-Namen inklusive Kompression-Pointern (0xC0) aus dem Paket."""
    labels: list[str] = []
    jumped = False
    next_offset = offset
    seen_pointers: set[int] = set()

    while offset < len(packet):
        length = packet[offset]
        if length == 0:
            if not jumped:
                next_offset = offset + 1
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(packet):
                break
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            if pointer in seen_pointers:
                break
            seen_pointers.add(pointer)
            if not jumped:
                next_offset = offset + 2
            offset = pointer
            jumped = True
            continue

        offset += 1
        end = offset + length
        if end > len(packet):
            break
        labels.append(packet[offset:end].decode("utf-8", errors="replace"))
        offset = end

    return ".".join(labels), next_offset


def _query_ptr_udp(ip_str: str, dns_server: str, timeout: float = 1.0) -> str:
    """Sendet eine einzelne UDP-PTR-Anfrage an den angegebenen DNS-Server."""
    qname = ipaddress.ip_address(ip_str).reverse_pointer
    txid = random.randint(0, 0xFFFF)
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    question = _encode_dns_name(qname) + struct.pack("!HH", 12, 1)
    packet = header + question

    family = socket.AF_INET6 if ":" in dns_server else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (dns_server, 53))
        resp, _ = sock.recvfrom(4096)
    except Exception:
        return ""
    finally:
        sock.close()

    if len(resp) < 12:
        return ""

    resp_txid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", resp[:12])
    if resp_txid != txid or (flags & 0x8000) == 0 or ancount == 0:
        return ""

    pos = 12
    for _ in range(qdcount):
        _, pos = _decode_dns_name(resp, pos)
        pos += 4
        if pos > len(resp):
            return ""

    for _ in range(ancount):
        if pos + 10 > len(resp):
            break
        _, pos = _decode_dns_name(resp, pos)
        if pos + 10 > len(resp):
            break
        rtype, _, _, rdlength = struct.unpack("!HHIH", resp[pos : pos + 10])
        pos += 10
        rdata_end = pos + rdlength
        if rdata_end > len(resp):
            break
        if rtype == 12:
            hostname, _ = _decode_dns_name(resp, pos)
            return hostname.rstrip(".")
        pos = rdata_end

    return ""


async def resolve_ptr(
    ip_str: str,
    dns_servers: list[str] | None = None,
    default_dns_servers: list[str] | None = None,
) -> str:
    """Löst den PTR-Hostnamen für eine IP nacheinander über die konfigurierten DNS-Server auf."""
    servers = (
        dns_servers
        if dns_servers is not None
        else get_configured_dns_servers(default_dns_servers=default_dns_servers)
    )
    for server in servers:
        hostname = await asyncio.to_thread(_query_ptr_udp, ip_str, server, 1.0)
        if hostname:
            return hostname
    return ""


def _read_arp_table() -> dict[str, str]:
    """Liest bekannte IP -> MAC-Zuordnungen aus /proc/net/arp (nur gültige, nicht-leere MACs)."""
    macs: dict[str, str] = {}
    arp_path = "/proc/net/arp"
    if not os.path.exists(arp_path):
        return macs

    try:
        with open(arp_path, "r", encoding="utf-8", errors="ignore") as fh:
            lines = fh.readlines()[1:]
        for line in lines:
            parts = line.split()
            if len(parts) >= 4:
                ip_addr = parts[0].strip()
                mac_addr = parts[3].strip().lower()
                if MAC_RE.match(mac_addr) and mac_addr != "00:00:00:00:00:00":
                    macs[ip_addr] = mac_addr
    except Exception:
        return macs
    return macs


def ensure_subnet_ips(vlan_id: int, cidr_or_range: str) -> None:
    """Legt fehlende IP-Einträge für einen Zielbereich als 'frei' in der Datenbank an."""
    _, hosts = parse_target_ips(cidr_or_range)
    if not hosts:
        return

    conn = get_connection()
    try:
        existing = {
            row["ip"]
            for row in conn.execute(
                "SELECT ip FROM ips WHERE vlan_id = ?", (vlan_id,)
            ).fetchall()
        }
        missing = [(vlan_id, ip, "frei", 0) for ip in hosts if ip not in existing]
        if missing:
            conn.executemany(
                "INSERT INTO ips (vlan_id, ip, status, fail_count) VALUES (?, ?, ?, ?)",
                missing,
            )
            conn.commit()
    finally:
        conn.close()


async def _ping_one(ip_str: str, sem: asyncio.Semaphore) -> tuple[str, bool]:
    """Pingt eine einzelne IP-Adresse asynchron und begrenzt parallele Probes via Semaphore."""
    async with sem:
        try:
            res = await async_ping(
                ip_str, count=1, timeout=PING_TIMEOUT, privileged=True
            )
            return ip_str, bool(res.is_alive)
        except Exception:
            return ip_str, False


async def scan_vlan(vlan_id: int, default_dns_servers: list[str] | None = None) -> None:
    """Scant alle IPs eines VLANs per ICMP, respektiert Reservierungen und VLAN-Limits."""
    global_max_fails = get_max_fail_count()

    conn = get_connection()
    try:
        cols = _vlan_table_columns(conn)
        has_fail_override = "max_fail_count" in cols
        select_cols = ["id", "cidr", "dns_servers"]
        if has_fail_override:
            select_cols.append("max_fail_count")
        vlan = conn.execute(
            f"SELECT {', '.join(select_cols)} FROM vlans WHERE id = ?",
            (vlan_id,),
        ).fetchone()
    finally:
        conn.close()

    if not vlan:
        return

    vlan_fail_override = vlan["max_fail_count"] if has_fail_override else None
    if vlan_fail_override is not None and int(vlan_fail_override) > 0:
        active_max_fail_count = max(1, min(100, int(vlan_fail_override)))
    else:
        active_max_fail_count = global_max_fails

    ensure_subnet_ips(vlan["id"], vlan["cidr"])

    conn = get_connection()
    try:
        ip_cols = {
            row["name"] for row in conn.execute("PRAGMA table_info(ips)").fetchall()
        }
        has_res_note = "reservation_note" in ip_cols
        select_ip_cols = [
            "id",
            "ip",
            "status",
            "mac_address",
            "dns_hostname",
            "fail_count",
            "last_seen",
        ]
        if has_res_note:
            select_ip_cols.append("reservation_note")
        rows: list[dict[str, Any]] = [
            dict(r)
            for r in conn.execute(
                f"SELECT {', '.join(select_ip_cols)} FROM ips WHERE vlan_id = ?",
                (vlan_id,),
            ).fetchall()
        ]
    finally:
        conn.close()

    now_iso = datetime.now(timezone.utc).isoformat()
    if not rows:
        await asyncio.to_thread(apply_pve_enrichment, vlan["id"], vlan["cidr"])
        _update_vlan_last_scan(vlan["id"], now_iso)
        return

    sem = asyncio.Semaphore(PING_CONCURRENCY)
    ping_results = dict(
        await asyncio.gather(*(_ping_one(row["ip"], sem) for row in rows))
    )

    arp_map = await asyncio.to_thread(_read_arp_table)
    dns_servers = get_configured_dns_servers(
        vlan["dns_servers"], default_dns_servers=default_dns_servers
    )

    for row in rows:
        ip_str = row["ip"]
        alive = ping_results.get(ip_str, False)
        ptr_name = (
            await resolve_ptr(ip_str, dns_servers=dns_servers)
            if alive
            else (row["dns_hostname"] or "")
        )
        detected_mac = arp_map.get(ip_str, "")
        mac_val = detected_mac or (row["mac_address"] or "")
        last_seen_val = now_iso if alive else row.get("last_seen")
        was_reservation_note = (
            bool(row.get("reservation_note")) if has_res_note else False
        )

        if alive:
            new_status = "belegt"
            new_fail_count = 0
            clear_reservation = was_reservation_note
        else:
            clear_reservation = False
            prev_fails = int(row["fail_count"] or 0)
            if row["status"] == "belegt" or row["status"] == "nicht_erreichbar":
                new_fail_count = prev_fails + 1
                new_status = (
                    "nicht_erreichbar"
                    if new_fail_count >= active_max_fail_count
                    else row["status"]
                )
            elif row["status"] == "reserviert":
                # Reservierte IPs bleiben bei Ausfall reserviert und behalten Notiz
                new_fail_count = 0
                new_status = "reserviert"
            else:
                new_fail_count = 0
                new_status = "frei"

        conn = get_connection()
        try:
            if clear_reservation:
                # Reservierungs-Kommentar leeren, damit danach PVE-Notiz greifen kann
                conn.execute(
                    """
                    UPDATE ips
                    SET status = ?, mac_address = ?, dns_hostname = ?, fail_count = ?, last_seen = ?,
                        note = '', reservation_note = 0
                    WHERE id = ?
                    """,
                    (
                        new_status,
                        mac_val,
                        ptr_name,
                        new_fail_count,
                        last_seen_val,
                        row["id"],
                    ),
                )
            else:
                conn.execute(
                    """
                    UPDATE ips
                    SET status = ?, mac_address = ?, dns_hostname = ?, fail_count = ?, last_seen = ?
                    WHERE id = ?
                    """,
                    (
                        new_status,
                        mac_val,
                        ptr_name,
                        new_fail_count,
                        last_seen_val,
                        row["id"],
                    ),
                )
            conn.commit()
        finally:
            conn.close()

    await asyncio.to_thread(apply_pve_enrichment, vlan["id"], vlan["cidr"])
    _update_vlan_last_scan(vlan["id"], now_iso)


async def scan_all_vlans(default_dns_servers: list[str] | None = None) -> None:
    """Führt scan_vlan nacheinander für alle VLANs aus (manuell / Gesamtlauf)."""
    resolved_defaults = get_default_dns_servers(default_dns_servers)
    conn = get_connection()
    try:
        vlans = conn.execute("SELECT id FROM vlans ORDER BY id").fetchall()
    finally:
        conn.close()

    for v in vlans:
        await scan_vlan(v["id"], default_dns_servers=resolved_defaults)


async def scan_due_vlans(default_dns_servers: list[str] | None = None) -> int:
    """Scannt im Hintergrund nur VLANs, deren effektives Scan-Intervall abgelaufen ist."""
    resolved_defaults = get_default_dns_servers(default_dns_servers)
    global_interval = get_global_scan_interval_seconds()
    now_utc = datetime.now(timezone.utc)

    conn = get_connection()
    try:
        cols = _vlan_table_columns(conn)
        has_interval = "scan_interval_seconds" in cols
        has_last_scan = "last_scan" in cols
        select_cols = ["id"]
        if has_interval:
            select_cols.append("scan_interval_seconds")
        if has_last_scan:
            select_cols.append("last_scan")
        vlans = [
            dict(r)
            for r in conn.execute(
                f"SELECT {', '.join(select_cols)} FROM vlans ORDER BY id"
            ).fetchall()
        ]
    finally:
        conn.close()

    scanned_count = 0
    for v in vlans:
        override_sec = v.get("scan_interval_seconds") if has_interval else None
        if override_sec is not None and int(override_sec) > 0:
            effective_interval = max(10, min(86400, int(override_sec)))
        else:
            effective_interval = global_interval

        last_scan_iso = v.get("last_scan") if has_last_scan else None
        if is_vlan_scan_due(last_scan_iso, effective_interval, now_utc=now_utc):
            await scan_vlan(v["id"], default_dns_servers=resolved_defaults)
            scanned_count += 1

    return scanned_count
