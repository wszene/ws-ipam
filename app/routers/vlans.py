from __future__ import annotations

from typing import Any
from urllib.parse import unquote

from fastapi import APIRouter, Form, HTTPException, Query, Request
from fastapi.responses import RedirectResponse
from starlette import status

from app.database import get_connection, list_pve_clusters
from app.deps import (
    append_saved_params,
    format_last_scan,
    format_scan_interval_label,
    get_active_default_dns,
    get_app_subtitle,
    get_app_title,
    get_available_dns_options,
    get_scan_interval_seconds,
    parse_bool_flag,
    parse_optional_positive_int,
    parse_optional_pve_cluster_id,
    require_auth,
)
from app.scanner import (
    ensure_subnet_ips,
    get_configured_dns_servers,
    parse_dns_list,
    parse_target_ips,
    scan_vlan,
)

# Optionales PVE-Modul für Metadaten-Anreicherung in der Detailansicht
try:
    from app.pve import attach_pve_metadata  # type: ignore[import-not-found]
except ImportError:
    attach_pve_metadata = None  # type: ignore[assignment]

router = APIRouter()


@router.get("/")
async def index(
    request: Request,
    added: int = Query(default=0),
    scanned: str = Query(default=""),
    scanned_vlan: int | None = Query(default=None),
    scan_error: int = Query(default=0),
    scan_msg: str = Query(default=""),
) -> Any:
    """Lädt alle VLANs samt IP-Kacheln, Statuszählern, Overrides und Scan-Meldungen."""
    redirect = require_auth(request)
    if redirect:
        return redirect

    conn = get_connection()
    try:
        vlans_raw = [
            dict(r)
            for r in conn.execute("SELECT * FROM vlans ORDER BY vlan_id, id").fetchall()
        ]
        ip_cols = {
            row["name"] for row in conn.execute("PRAGMA table_info(ips)").fetchall()
        }
        selected_cols = [
            col
            for col in [
                "id",
                "vlan_id",
                "ip",
                "status",
                "is_static",
                "mac_address",
                "dns_hostname",
                "custom_hostname",
                "note",
                "reservation_note",
                "fail_count",
            ]
            if col in ip_cols
        ]
        select_sql = ", ".join(selected_cols) if selected_cols else "*"
        ips_raw = [
            dict(r)
            for r in conn.execute(
                f"SELECT {select_sql} FROM ips ORDER BY id ASC"
            ).fetchall()
        ]
    finally:
        conn.close()

    ips_by_vlan: dict[int, list[dict[str, Any]]] = {}
    for item in ips_raw:
        vid = item["vlan_id"]
        last_octet = item["ip"].split(".")[-1] if "." in item["ip"] else item["ip"]
        effective_dns = (item.get("dns_hostname") or "").strip() or (
            item.get("custom_hostname") or ""
        ).strip()
        ips_by_vlan.setdefault(vid, []).append(
            {
                **item,
                "is_static": int(item.get("is_static") or 0),
                "reservation_note": int(item.get("reservation_note") or 0),
                "mac_address": item.get("mac_address") or "",
                "last_octet": last_octet,
                "effective_dns": effective_dns,
            }
        )

    pve_clusters = [dict(r) for r in list_pve_clusters(only_enabled=False)]
    pve_cluster_names = {
        int(c["id"]): str(c["name"]) for c in pve_clusters if c.get("id") is not None
    }

    vlans: list[dict[str, Any]] = []
    for v in vlans_raw:
        v_ips = ips_by_vlan.get(v["id"], [])
        pve_enabled = int(v.get("pve_enabled") or 0)
        pve_cluster_id = v.get("pve_cluster_id")
        raw_interval = v.get("scan_interval_seconds")
        raw_fails = v.get("max_fail_count")
        vlans.append(
            {
                **v,
                "pve_enabled": pve_enabled,
                "pve_cluster_id": pve_cluster_id,
                "pve_cluster_name": (
                    pve_cluster_names.get(int(pve_cluster_id))
                    if pve_cluster_id is not None
                    else None
                ),
                "scan_interval_seconds": (
                    int(raw_interval)
                    if raw_interval is not None and int(raw_interval) > 0
                    else None
                ),
                "max_fail_count": (
                    int(raw_fails)
                    if raw_fails is not None and int(raw_fails) > 0
                    else None
                ),
                "vlan_dns_list": parse_dns_list(v.get("dns_servers")),
                "last_scan_display": format_last_scan(v.get("last_scan")),
                "ips": v_ips,
                "total_ips": len(v_ips),
                "belegt_count": sum(1 for x in v_ips if x["status"] == "belegt"),
                "nicht_erreichbar_count": sum(
                    1 for x in v_ips if x["status"] == "nicht_erreichbar"
                ),
                "reserviert_count": sum(
                    1 for x in v_ips if x["status"] == "reserviert"
                ),
                "frei_count": sum(1 for x in v_ips if x["status"] == "frei"),
            }
        )

    interval_sec = get_scan_interval_seconds()
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "app_title": get_app_title(),
            "app_subtitle": get_app_subtitle(),
            "vlans": vlans,
            "pve_clusters": pve_clusters,
            "available_dns_servers": get_available_dns_options(),
            "scan_interval_seconds": interval_sec,
            "scan_interval_label": format_scan_interval_label(interval_sec),
            "added": bool(added),
            "scanned": scanned.strip(),
            "scanned_vlan": scanned_vlan,
            "scan_error": bool(scan_error),
            "scan_msg": unquote(scan_msg).strip(),
        },
    )


@router.post("/vlans/add")
async def add_vlan(
    request: Request,
    name: str = Form(...),
    vlan_id: int | None = Form(default=None),
    cidr: str = Form(...),
    dns_servers: list[str] = Form(default=[]),
    pve_enabled: str = Form(default=""),
    pve_cluster_id: str = Form(default=""),
    scan_interval_seconds: str = Form(default=""),
    max_fail_count: str = Form(default=""),
) -> RedirectResponse:
    """Legt einen neuen VLAN-/IP-Bereich an, erzeugt die IPs und startet einen Initialscan."""
    redirect = require_auth(request)
    if redirect:
        return redirect

    clean_name = name.strip()
    clean_cidr = cidr.strip()
    if not clean_name or not clean_cidr:
        raise HTTPException(
            status_code=400, detail="Name und CIDR/IP-Bereich sind erforderlich."
        )

    try:
        normalized_target, _ = parse_target_ips(clean_cidr)
    except ValueError as exc:
        raise HTTPException(
            status_code=400, detail=f"Ungültiges Ziel/Subnetz: {exc}"
        ) from exc

    selected_dns = ", ".join(parse_dns_list(",".join(dns_servers)))
    pve_flag = parse_bool_flag(pve_enabled)
    parsed_cluster_id = parse_optional_pve_cluster_id(pve_cluster_id)
    interval_override = parse_optional_positive_int(
        scan_interval_seconds, min_val=60, max_val=86400, label="Scan-Intervall"
    )
    fail_override = parse_optional_positive_int(
        max_fail_count, min_val=1, max_val=100, label="Fehlversuche"
    )

    conn = get_connection()
    try:
        cur = conn.execute(
            """
            INSERT INTO vlans (
                name, vlan_id, cidr, dns_servers, pve_enabled, pve_cluster_id,
                scan_interval_seconds, max_fail_count
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                clean_name,
                vlan_id,
                normalized_target,
                selected_dns,
                pve_flag,
                parsed_cluster_id,
                interval_override,
                fail_override,
            ),
        )
        conn.commit()
        new_id = cur.lastrowid
    finally:
        conn.close()

    if new_id is not None:
        ensure_subnet_ips(int(new_id), normalized_target)
        await scan_vlan(int(new_id), default_dns_servers=get_active_default_dns())

    return RedirectResponse(url="/?added=1", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/vlans/{vlan_id}/delete")
async def delete_vlan(request: Request, vlan_id: int) -> RedirectResponse:
    """Löscht einen VLAN-/IP-Bereich inklusive aller zugehörigen IP-Einträge."""
    redirect = require_auth(request)
    if redirect:
        return redirect

    conn = get_connection()
    try:
        existing = conn.execute(
            "SELECT id FROM vlans WHERE id = ?", (vlan_id,)
        ).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="VLAN nicht gefunden.")
        conn.execute("DELETE FROM ips WHERE vlan_id = ?", (vlan_id,))
        conn.execute("DELETE FROM vlans WHERE id = ?", (vlan_id,))
        conn.commit()
    finally:
        conn.close()

    return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/vlans/{vlan_id}/update")
async def update_vlan(
    request: Request,
    vlan_id: int,
    name: str = Form(...),
    vlan_tag: str = Form(default=""),
    cidr: str = Form(...),
    dns_servers: list[str] = Form(default=[]),
    pve_enabled: str = Form(default=""),
    pve_cluster_id: str = Form(default=""),
    scan_interval_seconds: str = Form(default=""),
    max_fail_count: str = Form(default=""),
) -> RedirectResponse:
    """Aktualisiert ein VLAN inklusive optionaler Scan- und Fehlversuchs-Overrides."""
    redirect = require_auth(request)
    if redirect:
        return redirect

    clean_name = name.strip()
    clean_cidr = cidr.strip()
    if not clean_name or not clean_cidr:
        raise HTTPException(
            status_code=400, detail="Name und CIDR/IP-Bereich sind erforderlich."
        )

    parsed_vlan_id: int | None = None
    clean_tag = vlan_tag.strip()
    if clean_tag:
        try:
            parsed_vlan_id = int(clean_tag)
            if not (1 <= parsed_vlan_id <= 4094):
                raise ValueError("VLAN-ID muss zwischen 1 und 4094 liegen.")
        except ValueError as exc:
            raise HTTPException(
                status_code=400, detail=f"Ungültige VLAN-ID: {exc}"
            ) from exc

    try:
        normalized_target, _ = parse_target_ips(clean_cidr)
    except ValueError as exc:
        raise HTTPException(
            status_code=400, detail=f"Ungültiges Ziel/Subnetz: {exc}"
        ) from exc

    selected_dns = ", ".join(parse_dns_list(",".join(dns_servers)))
    pve_flag = parse_bool_flag(pve_enabled)
    parsed_cluster_id = parse_optional_pve_cluster_id(pve_cluster_id)
    interval_override = parse_optional_positive_int(
        scan_interval_seconds, min_val=60, max_val=86400, label="Scan-Intervall"
    )
    fail_override = parse_optional_positive_int(
        max_fail_count, min_val=1, max_val=100, label="Fehlversuche"
    )

    conn = get_connection()
    try:
        existing = conn.execute(
            "SELECT id, cidr FROM vlans WHERE id = ?", (vlan_id,)
        ).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Bereich nicht gefunden.")

        old_cidr = existing["cidr"]
        conn.execute(
            """
            UPDATE vlans
            SET name = ?, vlan_id = ?, cidr = ?, dns_servers = ?,
                pve_enabled = ?, pve_cluster_id = ?,
                scan_interval_seconds = ?, max_fail_count = ?
            WHERE id = ?
            """,
            (
                clean_name,
                parsed_vlan_id,
                normalized_target,
                selected_dns,
                pve_flag,
                parsed_cluster_id,
                interval_override,
                fail_override,
                vlan_id,
            ),
        )
        conn.commit()
    finally:
        conn.close()

    if normalized_target != old_cidr:
        ensure_subnet_ips(vlan_id, normalized_target)
        await scan_vlan(vlan_id, default_dns_servers=get_active_default_dns())

    return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/vlan/{vlan_id}")
async def vlan_detail(
    request: Request,
    vlan_id: int,
    q: str = Query(default=""),
    status_filter: str = Query(default="", alias="status"),
    static_filter: str = Query(default="", alias="static"),
    focus_ip: str = Query(default=""),
    saved: int = Query(default=0),
    saved_ip: str = Query(default=""),
    scanned: int = Query(default=0),
    scan_error: int = Query(default=0),
    scan_msg: str = Query(default=""),
) -> Any:
    """Zeigt die gefilterte IP-Tabelle, Host-Details und PVE-Metadaten eines VLANs."""
    redirect = require_auth(request)
    if redirect:
        return redirect

    conn = get_connection()
    try:
        vlan = conn.execute("SELECT * FROM vlans WHERE id = ?", (vlan_id,)).fetchone()
        if not vlan:
            raise HTTPException(status_code=404, detail="VLAN nicht gefunden.")

        sql = "SELECT * FROM ips WHERE vlan_id = ?"
        params: list[Any] = [vlan_id]

        if status_filter in {"belegt", "nicht_erreichbar", "reserviert", "frei"}:
            sql += " AND status = ?"
            params.append(status_filter)

        clean_static = static_filter.strip().lower()
        if clean_static in {"1", "true", "static", "yes"}:
            sql += " AND COALESCE(is_static, 0) = 1"
            clean_static = "static"
        elif clean_static in {"0", "false", "dynamic", "no"}:
            sql += " AND COALESCE(is_static, 0) = 0"
            clean_static = "dynamic"
        else:
            clean_static = ""

        clean_q = q.strip()
        if clean_q:
            sql += """
                AND (
                    ip LIKE ?
                    OR COALESCE(mac_address, '') LIKE ?
                    OR COALESCE(dns_hostname, '') LIKE ?
                    OR COALESCE(custom_hostname, '') LIKE ?
                    OR COALESCE(note, '') LIKE ?
                    OR COALESCE(patch_panel, '') LIKE ?
                    OR COALESCE(switch_port, '') LIKE ?
                    OR COALESCE(switch_name, '') LIKE ?
                    OR COALESCE(cable_label, '') LIKE ?
                )
            """
            like_val = f"%{clean_q}%"
            params.extend([like_val] * 9)

        sql += " ORDER BY id ASC"
        raw_ips = [dict(r) for r in conn.execute(sql, params).fetchall()]

        ips: list[dict[str, Any]] = []
        for item in raw_ips:
            auto_dns = (item.get("dns_hostname") or "").strip()
            manual_dns = (item.get("custom_hostname") or "").strip()
            ips.append(
                {
                    **item,
                    "is_static": int(item.get("is_static") or 0),
                    "reservation_note": int(item.get("reservation_note") or 0),
                    "auto_dns": auto_dns,
                    "manual_dns": manual_dns,
                    "display_dns": auto_dns or manual_dns,
                    "pve_os": "",
                    "pve_tags": "",
                }
            )

        vlan_dict = dict(vlan)
        if callable(attach_pve_metadata):
            cluster_id = vlan_dict.get("pve_cluster_id")
            parsed_cluster_id = (
                int(cluster_id)
                if cluster_id is not None and str(cluster_id).strip()
                else None
            )
            attach_pve_metadata(
                conn,
                vlan_dict.get("cidr"),
                ips,
                cluster_id=parsed_cluster_id,
            )
    finally:
        conn.close()

    effective_dns_list = get_configured_dns_servers(
        vlan_dict.get("dns_servers"),
        default_dns_servers=get_active_default_dns(),
    )

    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="vlan_detail.html",
        context={
            "app_title": get_app_title(),
            "app_subtitle": get_app_subtitle(),
            "vlan": vlan_dict,
            "effective_dns_servers": effective_dns_list,
            "ips": ips,
            "q": clean_q,
            "status_filter": status_filter,
            "static_filter": clean_static,
            "focus_ip": focus_ip.strip(),
            "saved": bool(saved),
            "saved_ip": saved_ip.strip(),
            "scanned": bool(scanned),
            "scan_error": bool(scan_error),
            "scan_msg": unquote(scan_msg).strip(),
        },
    )


@router.post("/ips/{ip_id}/reserve")
async def reserve_ip(
    ip_id: int,
    request: Request,
    note: str = Form(...),
) -> RedirectResponse:
    """Reserviert eine freie IP mit Kommentar; bleibt bis zum ersten Scan-Treffer erhalten."""
    redirect = require_auth(request)
    if redirect:
        return redirect

    clean_note = note.replace("\r\n", "\n").replace("\r", "\n").strip()
    if not clean_note:
        raise HTTPException(
            status_code=400,
            detail="Für eine Reservierung ist ein Kommentar erforderlich.",
        )

    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT id, vlan_id, ip, status FROM ips WHERE id = ?", (ip_id,)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="IP-Eintrag nicht gefunden.")
        if row["status"] != "frei":
            raise HTTPException(
                status_code=400,
                detail="Nur freie IP-Adressen können reserviert werden.",
            )
        conn.execute(
            """
            UPDATE ips
            SET status = 'reserviert', note = ?, reservation_note = 1, fail_count = 0
            WHERE id = ?
            """,
            (clean_note, ip_id),
        )
        conn.commit()
    finally:
        conn.close()

    ip_str = str(row["ip"])
    referer = request.headers.get("referer")
    if referer and "/vlan/" in referer:
        return RedirectResponse(
            url=append_saved_params(referer, ip_str),
            status_code=status.HTTP_303_SEE_OTHER,
        )
    return RedirectResponse(
        url=f"/vlan/{row['vlan_id']}?focus_ip={ip_str}&saved=1&saved_ip={ip_str}#ip-{ip_str.replace('.', '-')}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.post("/ips/{ip_id}/update")
async def update_ip_details(
    ip_id: int,
    request: Request,
    is_static: str = Form(default=""),
    mac_address: str = Form(default=""),
    custom_hostname: str = Form(default=""),
    note: str = Form(default=""),
    patch_panel: str = Form(default=""),
    switch_port: str = Form(default=""),
    switch_name: str = Form(default=""),
    cable_label: str = Form(default=""),
) -> RedirectResponse:
    """Speichert manuelle Host-, MAC-, Statik- und Verkabelungsdaten für eine IP."""
    redirect = require_auth(request)
    if redirect:
        return redirect

    static_flag = parse_bool_flag(is_static)
    clean_mac = mac_address.strip().lower()
    clean_note = note.replace("\r\n", "\n").replace("\r", "\n").strip()

    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT id, vlan_id, ip FROM ips WHERE id = ?", (ip_id,)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="IP-Eintrag nicht gefunden.")

        conn.execute(
            """
            UPDATE ips
            SET
                is_static = ?,
                mac_address = ?,
                custom_hostname = ?,
                note = ?,
                reservation_note = 0,
                patch_panel = ?,
                switch_port = ?,
                switch_name = ?,
                cable_label = ?
            WHERE id = ?
            """,
            (
                static_flag,
                clean_mac,
                custom_hostname.strip(),
                clean_note,
                patch_panel.strip(),
                switch_port.strip(),
                switch_name.strip(),
                cable_label.strip(),
                ip_id,
            ),
        )
        conn.commit()
    finally:
        conn.close()

    ip_str = str(row["ip"])
    referer = request.headers.get("referer")
    if referer and "/vlan/" in referer:
        return RedirectResponse(
            url=append_saved_params(referer, ip_str),
            status_code=status.HTTP_303_SEE_OTHER,
        )
    return RedirectResponse(
        url=f"/vlan/{row['vlan_id']}?focus_ip={ip_str}&saved=1&saved_ip={ip_str}#ip-{ip_str.replace('.', '-')}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.post("/ips/{ip_id}/release")
async def release_ip(ip_id: int, request: Request) -> RedirectResponse:
    """Setzt eine als 'nicht_erreichbar' oder 'reserviert' markierte IP wieder auf 'frei'."""
    redirect = require_auth(request)
    if redirect:
        return redirect

    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT id, vlan_id, ip, reservation_note FROM ips WHERE id = ?", (ip_id,)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="IP-Eintrag nicht gefunden.")
        if int(row["reservation_note"] or 0) == 1:
            conn.execute(
                "UPDATE ips SET status = 'frei', fail_count = 0, note = '', reservation_note = 0 WHERE id = ?",
                (ip_id,),
            )
        else:
            conn.execute(
                "UPDATE ips SET status = 'frei', fail_count = 0, reservation_note = 0 WHERE id = ?",
                (ip_id,),
            )
        conn.commit()
    finally:
        conn.close()

    referer = request.headers.get("referer")
    if referer and "/vlan/" in referer:
        return RedirectResponse(url=referer, status_code=status.HTTP_303_SEE_OTHER)
    return RedirectResponse(
        url=f"/vlan/{row['vlan_id']}?focus_ip={row['ip']}",
        status_code=status.HTTP_303_SEE_OTHER,
    )
