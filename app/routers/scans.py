from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import RedirectResponse
from starlette import status

from app.database import get_connection
from app.deps import (
    append_scan_redirect_params,
    get_active_default_dns,
    logger,
    require_auth,
)
from app.scanner import scan_all_vlans, scan_vlan

router = APIRouter()


@router.post("/scan/{vlan_id}")
async def trigger_vlan_scan(vlan_id: int, request: Request) -> RedirectResponse:
    """Startet einen Sofort-Scan für ein VLAN und leitet Fehler sauber per Redirect weiter."""
    redirect = require_auth(request)
    if redirect:
        return redirect

    conn = get_connection()
    try:
        existing = conn.execute(
            "SELECT id FROM vlans WHERE id = ?", (vlan_id,)
        ).fetchone()
    finally:
        conn.close()

    if not existing:
        raise HTTPException(status_code=404, detail="VLAN nicht gefunden.")

    # Merken, ob der Scan aus der Detailansicht ausgelöst wurde, um dorthin zurückzukehren
    referer = request.headers.get("referer")
    on_detail = bool(referer and f"/vlan/{vlan_id}" in referer)

    try:
        await scan_vlan(vlan_id, default_dns_servers=get_active_default_dns())
    except Exception as exc:
        logger.exception("Scan für VLAN %s fehlgeschlagen", vlan_id)
        err_text = f"Scan für VLAN #{vlan_id} fehlgeschlagen: {exc}"
        target = append_scan_redirect_params(
            f"/vlan/{vlan_id}" if on_detail else "/",
            scan_error=True,
            scan_msg=err_text,
        )
        return RedirectResponse(url=target, status_code=status.HTTP_303_SEE_OTHER)

    target = (
        append_scan_redirect_params(f"/vlan/{vlan_id}", scanned="1")
        if on_detail
        else append_scan_redirect_params("/", scanned="vlan", scanned_vlan=vlan_id)
    )
    return RedirectResponse(url=target, status_code=status.HTTP_303_SEE_OTHER)


@router.post("/scan-all")
async def trigger_scan_all(request: Request) -> RedirectResponse:
    """Startet einen Scan über alle VLANs und fängt Gesamtfehler ohne HTTP-500 ab."""
    redirect = require_auth(request)
    if redirect:
        return redirect

    try:
        await scan_all_vlans(default_dns_servers=get_active_default_dns())
    except Exception as exc:
        logger.exception("Scan über alle Netze fehlgeschlagen")
        target = append_scan_redirect_params(
            "/",
            scan_error=True,
            scan_msg=f"Scan über alle Netze fehlgeschlagen: {exc}",
        )
        return RedirectResponse(url=target, status_code=status.HTTP_303_SEE_OTHER)

    return RedirectResponse(
        url=append_scan_redirect_params("/", scanned="all"),
        status_code=status.HTTP_303_SEE_OTHER,
    )
