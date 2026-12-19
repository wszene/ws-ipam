from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Form, HTTPException, Query, Request
from fastapi.responses import RedirectResponse
from starlette import status

from app.database import get_connection, list_pve_clusters
from app.deps import (
    DEFAULT_APP_SUBTITLE,
    SCAN_INTERVAL_PRESETS,
    get_app_subtitle,
    get_app_title,
    get_max_fail_count_setting,
    get_scan_interval_seconds,
    get_setting,
    normalize_pve_base_url,
    parse_bool_flag,
    require_auth,
    set_setting,
    settings_redirect,
)
from app.scanner import DEFAULT_DNS_SERVERS, parse_dns_list

# Optionale PVE-Sync- und Testfunktionen aus app/pve.py
try:
    from app.pve import (  # type: ignore[import-not-found]
        sync_all_pve_clusters,
        sync_pve_cluster,
        test_pve_cluster_connection,
    )
except ImportError:
    sync_all_pve_clusters = None  # type: ignore[assignment]
    sync_pve_cluster = None  # type: ignore[assignment]
    test_pve_cluster_connection = None  # type: ignore[assignment]

router = APIRouter()


@router.get("/settings")
async def settings_page(
    request: Request,
    saved: int = Query(default=0),
    pve_msg: str = Query(default=""),
    pve_err: int = Query(default=0),
) -> Any:
    """Zeigt die globalen Einstellungen und die PVE-Cluster-Verwaltung an."""
    redirect = require_auth(request)
    if redirect:
        return redirect

    raw_defaults = get_setting("default_dns_servers", ", ".join(DEFAULT_DNS_SERVERS))
    raw_dns = get_setting("dns_servers", ", ".join(DEFAULT_DNS_SERVERS))
    pve_clusters = [dict(r) for r in list_pve_clusters(only_enabled=False)]

    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="settings.html",
        context={
            "app_title": get_app_title(),
            "app_subtitle": get_app_subtitle(),
            "scan_interval_seconds": get_scan_interval_seconds(),
            "max_fail_count": get_max_fail_count_setting(),
            "default_dns_servers": raw_defaults,
            "dns_servers": raw_dns,
            "pve_clusters": pve_clusters,
            "pve_message": pve_msg.strip(),
            "pve_error": bool(pve_err),
            "saved": bool(saved),
        },
    )


@router.post("/settings")
async def save_settings(
    request: Request,
    app_title: str = Form(default="ws-ipam"),
    app_subtitle: str = Form(default=DEFAULT_APP_SUBTITLE),
    scan_interval_preset: str = Form(default=""),
    scan_interval_seconds: str = Form(default=""),
    max_fail_count: str = Form(default=""),
    default_dns_servers: str = Form(default=""),
    dns_servers: str = Form(default=""),
) -> RedirectResponse:
    """Validiert und speichert alle globalen Einstellungen in der Datenbank."""
    redirect = require_auth(request)
    if redirect:
        return redirect

    clean_title = app_title.strip() or "ws-ipam"
    clean_subtitle = app_subtitle.strip() or DEFAULT_APP_SUBTITLE

    preset_clean = (scan_interval_preset or "").strip()
    if preset_clean == "custom":
        raw_sec = (scan_interval_seconds or "").strip()
    elif preset_clean.isdigit() and int(preset_clean) in SCAN_INTERVAL_PRESETS:
        raw_sec = preset_clean
    else:
        raw_sec = (scan_interval_seconds or "").strip()

    try:
        parsed_interval = int(raw_sec)
    except (ValueError, TypeError):
        parsed_interval = get_scan_interval_seconds()
    clean_interval = max(10, min(86400, parsed_interval))

    try:
        parsed_fail_count = int(max_fail_count.strip())
    except (ValueError, AttributeError):
        parsed_fail_count = get_max_fail_count_setting()
    clean_fail_count = max(1, min(100, parsed_fail_count))

    default_parts = parse_dns_list(default_dns_servers)
    clean_defaults = (
        ", ".join(default_parts) if default_parts else ", ".join(DEFAULT_DNS_SERVERS)
    )
    dns_parts = parse_dns_list(dns_servers)
    clean_dns = ", ".join(dns_parts) if dns_parts else clean_defaults

    set_setting("app_title", clean_title)
    set_setting("app_subtitle", clean_subtitle)
    set_setting("scan_interval_seconds", str(clean_interval))
    set_setting("max_fail_count", str(clean_fail_count))
    set_setting("default_dns_servers", clean_defaults)
    set_setting("dns_servers", clean_dns)
    return RedirectResponse(
        url="/settings?saved=1", status_code=status.HTTP_303_SEE_OTHER
    )


@router.post("/settings/pve-clusters/add")
async def add_pve_cluster(
    request: Request,
    name: str = Form(...),
    base_url: str = Form(...),
    api_token_id: str = Form(...),
    api_token_secret: str = Form(...),
    timeout_seconds: int = Form(default=10),
    verify_ssl: str = Form(default=""),
    enabled: str = Form(default=""),
) -> RedirectResponse:
    """Legt einen neuen PVE-Cluster inklusive API-Token in der Datenbank an."""
    redirect = require_auth(request)
    if redirect:
        return redirect

    clean_name = name.strip()
    clean_url = normalize_pve_base_url(base_url)
    clean_token_id = api_token_id.strip()
    clean_secret = api_token_secret.strip()
    clean_timeout = max(2, min(120, int(timeout_seconds or 10)))
    verify_flag = parse_bool_flag(verify_ssl)
    enabled_flag = parse_bool_flag(enabled)

    if not clean_name or not clean_token_id or not clean_secret:
        return settings_redirect(
            "Name, Token-ID und API-Token-Secret sind erforderlich.", is_error=True
        )

    conn = get_connection()
    try:
        conn.execute(
            """
            INSERT INTO pve_clusters (
                name, base_url, api_token_id, api_token_secret,
                verify_ssl, timeout_seconds, enabled
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                clean_name,
                clean_url,
                clean_token_id,
                clean_secret,
                verify_flag,
                clean_timeout,
                enabled_flag,
            ),
        )
        conn.commit()
    except Exception as exc:
        return settings_redirect(
            f"PVE-Cluster konnte nicht gespeichert werden: {exc}", is_error=True
        )
    finally:
        conn.close()

    return settings_redirect(f"PVE-Cluster „{clean_name}“ angelegt.")


@router.post("/settings/pve-clusters/{cluster_id}/update")
async def update_pve_cluster(
    cluster_id: int,
    request: Request,
    name: str = Form(...),
    base_url: str = Form(...),
    api_token_id: str = Form(...),
    api_token_secret: str = Form(default=""),
    timeout_seconds: int = Form(default=10),
    verify_ssl: str = Form(default=""),
    enabled: str = Form(default=""),
) -> RedirectResponse:
    """Aktualisiert einen PVE-Cluster; ein leeres Secret behält den Altstand."""
    redirect = require_auth(request)
    if redirect:
        return redirect

    clean_name = name.strip()
    clean_url = normalize_pve_base_url(base_url)
    clean_token_id = api_token_id.strip()
    clean_secret = api_token_secret.strip()
    clean_timeout = max(2, min(120, int(timeout_seconds or 10)))
    verify_flag = parse_bool_flag(verify_ssl)
    enabled_flag = parse_bool_flag(enabled)

    if not clean_name or not clean_token_id:
        return settings_redirect("Name und Token-ID sind erforderlich.", is_error=True)

    conn = get_connection()
    try:
        existing = conn.execute(
            "SELECT id FROM pve_clusters WHERE id = ?", (cluster_id,)
        ).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="PVE-Cluster nicht gefunden.")

        if clean_secret:
            conn.execute(
                """
                UPDATE pve_clusters
                SET name = ?, base_url = ?, api_token_id = ?, api_token_secret = ?,
                    verify_ssl = ?, timeout_seconds = ?, enabled = ?,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (
                    clean_name,
                    clean_url,
                    clean_token_id,
                    clean_secret,
                    verify_flag,
                    clean_timeout,
                    enabled_flag,
                    cluster_id,
                ),
            )
        else:
            conn.execute(
                """
                UPDATE pve_clusters
                SET name = ?, base_url = ?, api_token_id = ?,
                    verify_ssl = ?, timeout_seconds = ?, enabled = ?,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (
                    clean_name,
                    clean_url,
                    clean_token_id,
                    verify_flag,
                    clean_timeout,
                    enabled_flag,
                    cluster_id,
                ),
            )
        conn.commit()
    except HTTPException:
        raise
    except Exception as exc:
        return settings_redirect(
            f"PVE-Cluster konnte nicht aktualisiert werden: {exc}", is_error=True
        )
    finally:
        conn.close()

    return settings_redirect(f"PVE-Cluster „{clean_name}“ aktualisiert.")


@router.post("/settings/pve-clusters/{cluster_id}/delete")
async def delete_pve_cluster(cluster_id: int, request: Request) -> RedirectResponse:
    """Löscht einen PVE-Cluster samt zugehöriger Cache-Einträge."""
    redirect = require_auth(request)
    if redirect:
        return redirect

    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT id, name FROM pve_clusters WHERE id = ?", (cluster_id,)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="PVE-Cluster nicht gefunden.")
        cluster_name = str(row["name"])
        conn.execute("DELETE FROM pve_clusters WHERE id = ?", (cluster_id,))
        conn.commit()
    finally:
        conn.close()

    return settings_redirect(f"PVE-Cluster „{cluster_name}“ gelöscht.")


@router.post("/settings/pve-clusters/{cluster_id}/test")
async def test_pve_cluster(cluster_id: int, request: Request) -> RedirectResponse:
    """Testet den lesenden API-Zugriff eines einzelnen PVE-Clusters."""
    redirect = require_auth(request)
    if redirect:
        return redirect

    if not callable(test_pve_cluster_connection):
        return settings_redirect(
            "Modul app/pve.py ist noch nicht angelegt.", is_error=True
        )

    try:
        info = await asyncio.to_thread(test_pve_cluster_connection, cluster_id)
        return settings_redirect(f"PVE-Verbindungstest OK: {info}", is_error=False)
    except Exception as exc:
        return settings_redirect(
            f"PVE-Verbindungstest fehlgeschlagen: {exc}", is_error=True
        )


@router.post("/settings/pve-clusters/{cluster_id}/sync")
async def sync_single_pve_cluster(
    cluster_id: int, request: Request
) -> RedirectResponse:
    """Synchronisiert das Inventar eines einzelnen PVE-Clusters in den Cache."""
    redirect = require_auth(request)
    if redirect:
        return redirect

    if not callable(sync_pve_cluster):
        return settings_redirect(
            "Modul app/pve.py ist noch nicht angelegt.", is_error=True
        )

    try:
        summary = await asyncio.to_thread(sync_pve_cluster, cluster_id)
        return settings_redirect(f"PVE-Sync abgeschlossen: {summary}", is_error=False)
    except Exception as exc:
        return settings_redirect(f"PVE-Sync fehlgeschlagen: {exc}", is_error=True)


@router.post("/settings/pve-clusters/sync-all")
async def sync_all_pve_clusters_route(request: Request) -> RedirectResponse:
    """Synchronisiert alle aktiven PVE-Cluster in den Cache."""
    redirect = require_auth(request)
    if redirect:
        return redirect

    if not callable(sync_all_pve_clusters):
        return settings_redirect(
            "Modul app/pve.py ist noch nicht angelegt.", is_error=True
        )

    try:
        summary = await asyncio.to_thread(sync_all_pve_clusters)
        return settings_redirect(
            f"Alle PVE-Cluster synchronisiert: {summary}", is_error=False
        )
    except Exception as exc:
        return settings_redirect(f"PVE-Sync fehlgeschlagen: {exc}", is_error=True)
