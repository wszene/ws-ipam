from __future__ import annotations

import json
import re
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
