from __future__ import annotations

import ipaddress
import json
import re
import sqlite3
import ssl
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any

from app.database import (
    get_connection,
    list_pve_clusters,
    normalize_mac,
    replace_pve_guest_interfaces,
    upsert_pve_guest,
)

MAC_RE = re.compile(r"([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})")
IPCONFIG_IP_RE = re.compile(r"ip=([0-9a-fA-F:.]+)(?:/\d+)?")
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
_SOURCE_RANK = {"agent": 3, "lxc_status": 2, "config": 1}

# Lesbare Zuordnung für bekannte Proxmox-ostype-Werte (QEMU & LXC)
_OSTYPE_LABELS = {
    "l24": "Linux 2.4 Kernel",
    "l26": "Linux",
    "other": "Sonstiges",
    "solaris": "Solaris",
    "w2k": "Windows 2000",
    "w2k3": "Windows Server 2003",
    "w2k8": "Windows Server 2008",
    "wvista": "Windows Vista",
    "win7": "Windows 7",
    "win8": "Windows 8",
    "win10": "Windows 10",
    "win11": "Windows 11",
    "debian": "Debian",
    "ubuntu": "Ubuntu",
    "alpine": "Alpine Linux",
    "archlinux": "Arch Linux",
    "centos": "CentOS",
    "fedora": "Fedora",
    "gentoo": "Gentoo",
    "opensuse": "openSUSE",
    "rocky": "Rocky Linux",
    "alma": "AlmaLinux",
    "devuan": "Devuan",
    "nixos": "NixOS",
    "unmanaged": "Nicht verwaltet",
}


class PveApiError(RuntimeError):
    """Fehler bei der Kommunikation mit der Proxmox-VE-API."""


def _utc_now_iso() -> str:
    """Liefert den aktuellen UTC-Zeitstempel als ISO-String."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _build_ssl_context(verify_ssl: bool) -> ssl.SSLContext:
    """Erstellt den SSL-Kontext für Self-Signed- oder CA-geprüfte PVE-Endpunkte."""
    if verify_ssl:
        return ssl.create_default_context()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _pve_get_json(
    cluster: dict[str, Any],
    path: str,
    *,
    allow_guest_agent_errors: bool = False,
) -> Any:
    """Führt einen lesenden GET-Request gegen die Proxmox-API aus."""
    base_url = str(cluster["base_url"]).rstrip("/")
    token_id = str(cluster["api_token_id"]).strip()
    token_secret = str(cluster["api_token_secret"]).strip()
    timeout = max(2, min(120, int(cluster.get("timeout_seconds") or 10)))
    verify_ssl = bool(cluster.get("verify_ssl"))

    clean_path = path if path.startswith("/") else f"/{path}"
    url = f"{base_url}/api2/json{clean_path}"

    req = urllib.request.Request(
        url=url,
        headers={
            "Authorization": f"PVEAPIToken={token_id}={token_secret}",
            "Accept": "application/json",
        },
        method="GET",
    )

    try:
        with urllib.request.urlopen(
            req, timeout=timeout, context=_build_ssl_context(verify_ssl)
        ) as resp:
            raw_body = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        body_preview = ""
        try:
            body_preview = exc.read().decode("utf-8", errors="replace")[:200]
        except Exception:
            body_preview = ""
        if allow_guest_agent_errors and exc.code in {400, 403, 404, 500, 502, 503}:
            return None
        detail = f"HTTP {exc.code} bei {clean_path}"
        if body_preview:
            detail = f"{detail}: {body_preview}"
        raise PveApiError(detail) from exc
    except urllib.error.URLError as exc:
        if allow_guest_agent_errors:
            return None
        raise PveApiError(
            f"Verbindung zu {base_url} fehlgeschlagen: {exc.reason}"
        ) from exc
    except TimeoutError as exc:
        if allow_guest_agent_errors:
            return None
        raise PveApiError(f"Timeout bei {base_url}{clean_path}") from exc

    try:
        payload = json.loads(raw_body)
    except json.JSONDecodeError as exc:
        raise PveApiError(f"Ungültige JSON-Antwort von {clean_path}") from exc

    if isinstance(payload, dict) and "data" in payload:
        return payload["data"]
    return payload


def _extract_guest_os(
    cluster: dict[str, Any],
    node: str,
    guest_type: str,
    vmid: int,
    config_data: dict[str, Any],
) -> str:
    """Ermittelt das Gast-OS aus Config (ostype) und bei QEMU optional über den Guest Agent."""
    raw_ostype = str(config_data.get("ostype") or "").strip()
    os_label = _OSTYPE_LABELS.get(raw_ostype.lower(), raw_ostype)

    if guest_type == "qemu":
        agent_os = _pve_get_json(
            cluster,
            f"/nodes/{node}/qemu/{vmid}/agent/get-osinfo",
            allow_guest_agent_errors=True,
        )
        if isinstance(agent_os, dict):
            result = (
                agent_os.get("result")
                if isinstance(agent_os.get("result"), dict)
                else agent_os
            )
            if isinstance(result, dict):
                pretty = str(
                    result.get("pretty-name") or result.get("name") or ""
                ).strip()
                version = str(result.get("version") or "").strip()
                if pretty:
                    return (
                        f"{pretty} ({version})"
                        if version and version not in pretty
                        else pretty
                    )

    return os_label


def _extract_config_nics(config_data: dict[str, Any]) -> dict[str, dict[str, str]]:
    """Extrahiert NIC-Namen (net0, net1, ...), MACs und optionale IPs aus der Config."""
    nics: dict[str, dict[str, str]] = {}
    for key, val in config_data.items():
        if not isinstance(key, str) or not re.fullmatch(r"net\d+", key):
            continue
        if not isinstance(val, str):
            continue
        mac_match = MAC_RE.search(val)
        mac = normalize_mac(mac_match.group(1)) if mac_match else ""
        ip_match = IPCONFIG_IP_RE.search(val)
        ip = ip_match.group(1).strip() if ip_match else ""
        if ip in {"dhcp", "auto"}:
            ip = ""
        nics[key] = {"mac": mac, "ip": ip}

    for key, val in config_data.items():
        if not isinstance(key, str) or not re.fullmatch(r"ipconfig\d+", key):
            continue
        if not isinstance(val, str):
            continue
        net_key = "net" + key.removeprefix("ipconfig")
        ip_match = IPCONFIG_IP_RE.search(val)
        if not ip_match:
            continue
        ip = ip_match.group(1).strip()
        if ip in {"dhcp", "auto"}:
            ip = ""
        if ip:
            entry = nics.setdefault(net_key, {"mac": "", "ip": ""})
            if not entry["ip"]:
                entry["ip"] = ip
    return nics


def _is_ignored_ip(ip: str) -> bool:
    """Filtert Loopback- und Link-Local-Adressen heraus."""
    clean = (ip or "").strip().lower()
    if not clean:
        return True
    if clean.startswith(("127.", "169.254.", "fe80:", "::1")):
        return True
    return False


def _collect_lxc_interfaces(
    cluster: dict[str, Any],
    node: str,
    vmid: int,
    config_data: dict[str, Any],
) -> list[tuple[str, str, str, str]]:
    """Sammelt Interfaces, MACs und IPs eines LXC-Containers."""
    rows: list[tuple[str, str, str, str]] = []
    config_nics = _extract_config_nics(config_data)

    for iface_name, info in config_nics.items():
        mac = info.get("mac", "")
        ip = info.get("ip", "")
        if mac or (ip and not _is_ignored_ip(ip)):
            rows.append((iface_name, mac, "" if _is_ignored_ip(ip) else ip, "config"))

    runtime_ifaces = _pve_get_json(
        cluster, f"/nodes/{node}/lxc/{vmid}/interfaces", allow_guest_agent_errors=True
    )
    if isinstance(runtime_ifaces, list):
        for iface in runtime_ifaces:
            if not isinstance(iface, dict):
                continue
            name = str(iface.get("name") or "").strip()
            if not name or name == "lo":
                continue
            mac = normalize_mac(str(iface.get("hwaddr") or ""))
            if not mac and name in config_nics:
                mac = config_nics[name].get("mac", "")

            ips: list[str] = []
            inet = str(iface.get("inet") or "").strip()
            if inet:
                ips.append(inet.split("/", 1)[0])
            inet6 = str(iface.get("inet6") or "").strip()
            if inet6:
                ips.append(inet6.split("/", 1)[0])

            added_ip = False
            for ip in ips:
                if _is_ignored_ip(ip):
                    continue
                rows.append((name, mac, ip, "lxc_status"))
                added_ip = True
            if not added_ip and mac:
                rows.append((name, mac, "", "lxc_status"))

    return rows


def _collect_qemu_interfaces(
    cluster: dict[str, Any],
    node: str,
    vmid: int,
    config_data: dict[str, Any],
) -> list[tuple[str, str, str, str]]:
    """Sammelt Interfaces, MACs und IPs einer QEMU-VM (Config + Guest Agent)."""
    rows: list[tuple[str, str, str, str]] = []
    config_nics = _extract_config_nics(config_data)
    mac_to_net: dict[str, str] = {}

    for net_name, info in config_nics.items():
        mac = info.get("mac", "")
        ip = info.get("ip", "")
        if mac:
            mac_to_net[mac] = net_name
        if mac or (ip and not _is_ignored_ip(ip)):
            rows.append((net_name, mac, "" if _is_ignored_ip(ip) else ip, "config"))

    agent_data = _pve_get_json(
        cluster,
        f"/nodes/{node}/qemu/{vmid}/agent/network-get-interfaces",
        allow_guest_agent_errors=True,
    )
    result_list = (
        agent_data.get("result") if isinstance(agent_data, dict) else agent_data
    )
    if isinstance(result_list, list):
        for iface in result_list:
            if not isinstance(iface, dict):
                continue
            iface_name = str(iface.get("name") or "").strip()
            if not iface_name or iface_name == "lo":
                continue
            mac = normalize_mac(str(iface.get("hardware-address") or ""))
            mapped_name = mac_to_net.get(mac, iface_name)

            ip_entries = iface.get("ip-addresses")
            added_ip = False
            if isinstance(ip_entries, list):
                for entry in ip_entries:
                    if not isinstance(entry, dict):
                        continue
                    ip = str(entry.get("ip-address") or "").strip()
                    if _is_ignored_ip(ip):
                        continue
                    rows.append((mapped_name, mac, ip, "agent"))
                    added_ip = True
            if not added_ip and mac:
                rows.append((mapped_name, mac, "", "agent"))

    return rows


def _load_cluster_row(cluster_id: int) -> dict[str, Any]:
    """Lädt einen einzelnen PVE-Cluster aus der Datenbank."""
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM pve_clusters WHERE id = ?", (cluster_id,)
        ).fetchone()
    finally:
        conn.close()
    if not row:
        raise PveApiError(f"PVE-Cluster #{cluster_id} nicht gefunden.")
    return dict(row)


def _record_cluster_error(cluster_id: int, error_text: str) -> None:
    """Speichert die letzte Fehlermeldung am Cluster."""
    conn = get_connection()
    try:
        conn.execute(
            """
            UPDATE pve_clusters
            SET last_error = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (error_text[:500], cluster_id),
        )
        conn.commit()
    finally:
        conn.close()


def test_pve_cluster_connection(cluster_id: int) -> str:
    """Testet API-Version, Nodes und Leserechte eines PVE-Clusters."""
    cluster = _load_cluster_row(cluster_id)
    try:
        version_data = _pve_get_json(cluster, "/version")
        nodes_data = _pve_get_json(cluster, "/nodes")
    except Exception as exc:
        _record_cluster_error(cluster_id, str(exc))
        raise

    version_str = (
        str(version_data.get("version") or "unbekannt")
        if isinstance(version_data, dict)
        else "unbekannt"
    )
    node_count = len(nodes_data) if isinstance(nodes_data, list) else 0

    conn = get_connection()
    try:
        conn.execute(
            """
            UPDATE pve_clusters
            SET last_error = NULL, updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (cluster_id,),
        )
        conn.commit()
    finally:
        conn.close()

    return f"{cluster['name']} (PVE {version_str}, {node_count} Nodes)"


def sync_pve_cluster(cluster_id: int) -> str:
    """Synchronisiert alle VMs/LXCs und deren Interfaces eines Clusters in den Cache."""
    cluster = _load_cluster_row(cluster_id)
    synced_at = _utc_now_iso()

    try:
        resources = _pve_get_json(cluster, "/cluster/resources?type=vm")
        if not isinstance(resources, list):
            raise PveApiError("Unerwartetes Format bei /cluster/resources.")

        guest_records: list[tuple[dict[str, Any], list[tuple[str, str, str, str]]]] = []
        for item in resources:
            if not isinstance(item, dict):
                continue
            if int(item.get("template") or 0) == 1:
                continue
            guest_type = str(item.get("type") or "").strip().lower()
            if guest_type not in {"qemu", "lxc"}:
                continue
            node = str(item.get("node") or "").strip()
            if not node:
                continue
            try:
                vmid = int(item["vmid"])
            except (KeyError, TypeError, ValueError):
                continue

            config_data = _pve_get_json(
                cluster,
                f"/nodes/{node}/{guest_type}/{vmid}/config",
                allow_guest_agent_errors=True,
            )
            cfg_dict = config_data if isinstance(config_data, dict) else {}
            notes = str(cfg_dict.get("description") or "").strip()
            os_name = _extract_guest_os(cluster, node, guest_type, vmid, cfg_dict)

            if guest_type == "lxc":
                ifaces = _collect_lxc_interfaces(cluster, node, vmid, cfg_dict)
            else:
                ifaces = _collect_qemu_interfaces(cluster, node, vmid, cfg_dict)

            guest_records.append(
                (
                    {
                        "node": node,
                        "guest_type": guest_type,
                        "vmid": vmid,
                        "name": str(item.get("name") or "").strip(),
                        "os": os_name,
                        "tags": str(item.get("tags") or "").strip(),
                        "notes": notes,
                        "status": str(item.get("status") or "").strip(),
                    },
                    ifaces,
                )
            )

        conn = get_connection()
        try:
            seen_keys: set[tuple[str, int]] = set()
            for meta, ifaces in guest_records:
                seen_keys.add((meta["guest_type"], meta["vmid"]))
                guest_id = upsert_pve_guest(
                    conn,
                    cluster_id=cluster_id,
                    node=meta["node"],
                    guest_type=meta["guest_type"],
                    vmid=meta["vmid"],
                    name=meta["name"],
                    os_name=meta["os"],
                    tags=meta["tags"],
                    notes=meta["notes"],
                    status=meta["status"],
                    synced_at=synced_at,
                )
                replace_pve_guest_interfaces(conn, guest_id, ifaces)

            existing_guests = conn.execute(
                "SELECT id, guest_type, vmid FROM pve_guests WHERE cluster_id = ?",
                (cluster_id,),
            ).fetchall()
            for row in existing_guests:
                if (row["guest_type"], int(row["vmid"])) not in seen_keys:
                    conn.execute("DELETE FROM pve_guests WHERE id = ?", (row["id"],))

            conn.execute(
                """
                UPDATE pve_clusters
                SET last_synced_at = ?, last_error = NULL, updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (synced_at, cluster_id),
            )
            conn.commit()
        finally:
            conn.close()
    except Exception as exc:
        _record_cluster_error(cluster_id, str(exc))
        raise

    iface_total = sum(len(ifaces) for _, ifaces in guest_records)
    return (
        f"{cluster['name']}: {len(guest_records)} Gäste, "
        f"{iface_total} Interfaces synchronisiert"
    )


def sync_all_pve_clusters() -> str:
    """Synchronisiert alle aktiven PVE-Cluster und fasst das Ergebnis zusammen."""
    clusters = [dict(r) for r in list_pve_clusters(only_enabled=True)]
    if not clusters:
        return "keine aktiven Cluster konfiguriert"

    ok_parts: list[str] = []
    err_parts: list[str] = []

    for cluster in clusters:
        cid = int(cluster["id"])
        try:
            summary = sync_pve_cluster(cid)
            ok_parts.append(summary)
        except Exception as exc:
            err_parts.append(f"{cluster['name']} ({exc})")

    if err_parts and not ok_parts:
        raise PveApiError("; ".join(err_parts))
    if err_parts:
        return f"{' | '.join(ok_parts)} – Fehler: {'; '.join(err_parts)}"
    return " | ".join(ok_parts)


def _load_vlan_networks(
    conn: sqlite3.Connection,
) -> list[tuple[ipaddress._BaseNetwork, int, str, str]]:
    """Lädt alle VLANs/Bereiche als (Netzwerk, row_id, Label, CIDR) sortiert nach Prefixlänge."""
    rows = conn.execute(
        "SELECT id, name, vlan_id, cidr FROM vlans ORDER BY id ASC"
    ).fetchall()
    nets: list[tuple[ipaddress._BaseNetwork, int, str, str]] = []
    for r in rows:
        cidr_raw = str(r["cidr"] or "").strip()
        if not cidr_raw:
            continue
        try:
            if "/" in cidr_raw:
                net = ipaddress.ip_network(cidr_raw, strict=False)
            elif "-" in cidr_raw:
                start_s, end_s = [p.strip() for p in cidr_raw.split("-", 1)]
                start_ip = ipaddress.ip_address(start_s)
                end_ip = ipaddress.ip_address(end_s)
                if start_ip.version != end_ip.version:
                    continue
                nets_from_range = list(
                    ipaddress.summarize_address_range(start_ip, end_ip)
                )
                if not nets_from_range:
                    continue
                net = nets_from_range[0]
            else:
                continue
        except ValueError:
            continue

        row_id = int(r["id"])
        vlan_tag = r["vlan_id"]
        name = str(r["name"] or "").strip()
        if vlan_tag and name:
            label = f"VLAN {vlan_tag} ({name})"
        elif vlan_tag:
            label = f"VLAN {vlan_tag}"
        elif name:
            label = name
        else:
            label = str(net)
        nets.append((net, row_id, label, cidr_raw))

    nets.sort(key=lambda entry: entry[0].prefixlen, reverse=True)
    return nets


def _match_ip_to_vlan(
    ip_obj: ipaddress._BaseAddress,
    vlan_nets: list[tuple[ipaddress._BaseNetwork, int, str, str]],
) -> tuple[int | None, str, str]:
    """Sucht das passendste VLAN/Netzwerk für eine IP-Adresse."""
    for net, row_id, label, cidr_raw in vlan_nets:
        if ip_obj.version == net.version and ip_obj in net:
            return row_id, label, cidr_raw
    return None, "", ""


def attach_pve_metadata(
    conn: sqlite3.Connection,
    vlan_cidr: str | None,
    ips: list[dict[str, Any]],
    *,
    cluster_id: int | None = None,
) -> None:
    """Hängt PVE-Metadaten (inkl. OS, Tags, Multi-NIC- und Zielbereichs-Infos) an."""
    if not ips:
        return

    tables = {
        r["name"]
        for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
    }
    if not {"pve_clusters", "pve_guests", "pve_guest_interfaces"}.issubset(tables):
        return

    guest_cols = {
        r["name"] for r in conn.execute("PRAGMA table_info(pve_guests)").fetchall()
    }
    has_os_col = "os" in guest_cols
    os_select = "g.os," if has_os_col else "'' AS os,"

    network = None
    cidr_str = (vlan_cidr or "").strip()
    if cidr_str and "/" in cidr_str:
        try:
            network = ipaddress.ip_network(cidr_str, strict=False)
        except ValueError:
            network = None

    vlan_nets = _load_vlan_networks(conn)

    where_sql = "COALESCE(c.enabled, 1) = 1"
    params: list[Any] = []
    if cluster_id is not None:
        where_sql += " AND c.id = ?"
        params.append(cluster_id)

    rows = conn.execute(
        f"""
        SELECT
            g.id AS guest_id,
            g.vmid,
            g.guest_type,
            g.name AS guest_name,
            {os_select}
            g.tags,
            g.node,
            c.name AS cluster_name,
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
        return

    by_ip: dict[str, tuple[int, sqlite3.Row]] = {}
    by_mac: dict[str, tuple[int, sqlite3.Row]] = {}
    guest_ips: dict[int, list[str]] = {}
    guest_ifaces: dict[int, set[str]] = {}

    for r in rows:
        iface = (r["interface_name"] or "").strip().lower()
        if iface.startswith(_IGNORED_IFACE_PREFIXES):
            continue

        guest_id = int(r["guest_id"])
        rank = _SOURCE_RANK.get((r["source"] or "").strip().lower(), 0)
        ip_raw = (r["ip_address"] or "").strip()
        mac_norm = normalize_mac(r["mac_address"])

        if iface:
            guest_ifaces.setdefault(guest_id, set()).add(iface)

        valid_ip = ""
        if ip_raw and not _is_ignored_ip(ip_raw):
            try:
                ip_obj = ipaddress.ip_address(ip_raw)
                valid_ip = str(ip_obj)
                g_list = guest_ips.setdefault(guest_id, [])
                if valid_ip not in g_list:
                    g_list.append(valid_ip)
            except ValueError:
                valid_ip = ""

        in_vlan = False
        if valid_ip:
            try:
                ip_obj = ipaddress.ip_address(valid_ip)
                in_vlan = network is None or ip_obj in network
            except ValueError:
                in_vlan = False

        if valid_ip and in_vlan:
            cur = by_ip.get(valid_ip)
            if cur is None or rank >= cur[0]:
                by_ip[valid_ip] = (rank, r)

        if mac_norm:
            cur = by_mac.get(mac_norm)
            if cur is None or rank >= cur[0]:
                by_mac[mac_norm] = (rank, r)

    for item in ips:
        ip_str = (item.get("ip") or "").strip()
        mac_str = normalize_mac(item.get("mac_address"))

        match_entry = by_ip.get(ip_str) or (by_mac.get(mac_str) if mac_str else None)
        if not match_entry:
            continue

        match = match_entry[1]
        guest_id = int(match["guest_id"])
        all_guest_ips = guest_ips.get(guest_id, [])
        other_ips = [ip for ip in all_guest_ips if ip != ip_str]
        iface_count = max(len(guest_ifaces.get(guest_id, set())), len(all_guest_ips))

        other_targets: list[str] = []
        other_details: list[str] = []
        other_entries: list[dict[str, Any]] = []
        for oip in other_ips:
            try:
                oip_obj = ipaddress.ip_address(oip)
            except ValueError:
                other_details.append(oip)
                other_entries.append(
                    {"ip": oip, "label": "", "vlan_row_id": None, "cidr": ""}
                )
                continue

            row_id, matched_label, matched_cidr = _match_ip_to_vlan(oip_obj, vlan_nets)
            if matched_label:
                if matched_label not in other_targets:
                    other_targets.append(matched_label)
                other_details.append(f"{oip} ({matched_label})")
                other_entries.append(
                    {
                        "ip": oip,
                        "label": matched_label,
                        "vlan_row_id": row_id,
                        "cidr": matched_cidr,
                    }
                )
            else:
                cidr_fallback = (
                    f"{oip_obj}/32" if oip_obj.version == 4 else f"{oip_obj}/128"
                )
                if cidr_fallback not in other_targets:
                    other_targets.append(cidr_fallback)
                other_details.append(f"{oip} ({cidr_fallback})")
                other_entries.append(
                    {
                        "ip": oip,
                        "label": cidr_fallback,
                        "vlan_row_id": None,
                        "cidr": cidr_fallback,
                    }
                )

        raw_tags = str(match["tags"] or "").strip()
        formatted_tags = ", ".join(
            t.strip() for t in raw_tags.replace(";", ",").split(",") if t.strip()
        )

        item["pve_guest_type"] = match["guest_type"] or ""
        item["pve_guest_name"] = match["guest_name"] or ""
        item["pve_vmid"] = str(match["vmid"]) if match["vmid"] is not None else ""
        item["pve_os"] = str(match["os"] or "").strip()
        item["pve_tags"] = formatted_tags
        item["pve_cluster_name"] = match["cluster_name"] or ""
        item["pve_node"] = match["node"] or ""
        item["pve_interfaces_count"] = iface_count
        item["pve_other_ips"] = ", ".join(other_ips)
        item["pve_other_ips_targets"] = ", ".join(other_targets)
        item["pve_other_ips_details"] = ", ".join(other_details)
        item["pve_other_ips_entries"] = other_entries
