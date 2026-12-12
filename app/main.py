from __future__ import annotations

import asyncio
import ipaddress
import os
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Form, HTTPException, Query, Request
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette import status

from app.database import get_connection, init_db
from app.scanner import (
    DEFAULT_DNS_SERVERS,
    ensure_subnet_ips,
    scan_all_vlans,
    scan_vlan,
)

BACKGROUND_SCAN_INTERVAL = int(os.getenv("BACKGROUND_SCAN_INTERVAL", "300"))


def get_setting(key: str, default: str = "") -> str:
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT value FROM settings WHERE key = ?", (key,)
        ).fetchone()
    finally:
        conn.close()
    if not row or row["value"] is None:
        return default
    return str(row["value"])


def set_setting(key: str, value: str) -> None:
    conn = get_connection()
    try:
        conn.execute(
            """
            INSERT INTO settings (key, value) VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            """,
            (key, value),
        )
        conn.commit()
    finally:
        conn.close()


def get_app_title() -> str:
    title = get_setting("app_title", "ws-ipam").strip()
    return title or "ws-ipam"


async def _background_scanner_loop() -> None:
    while True:
        await asyncio.sleep(BACKGROUND_SCAN_INTERVAL)
        try:
            await scan_all_vlans()
        except Exception as exc:
            print(f"[Scanner-Fehler] Hintergrund-Scan fehlgeschlagen: {exc}")


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    task = asyncio.create_task(_background_scanner_loop())
    try:
        yield
    finally:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass


app = FastAPI(title="ws-ipam", lifespan=lifespan)
app.mount("/static", StaticFiles(directory="app/static"), name="static")
templates = Jinja2Templates(directory="app/templates")


@app.get("/")
async def index(request: Request) -> Any:
    conn = get_connection()
    try:
        vlans_raw = [
            dict(r)
            for r in conn.execute("SELECT * FROM vlans ORDER BY vlan_id, id").fetchall()
        ]
        ip_stats_raw = conn.execute(
            """
            SELECT
                vlan_id,
                COUNT(*) AS total_ips,
                SUM(CASE WHEN status = 'belegt' THEN 1 ELSE 0 END) AS belegt_count,
                SUM(CASE WHEN status = 'nicht_erreichbar' THEN 1 ELSE 0 END) AS nicht_erreichbar_count,
                SUM(CASE WHEN status = 'frei' THEN 1 ELSE 0 END) AS frei_count
            FROM ips
            GROUP BY vlan_id
            """
        ).fetchall()
    finally:
        conn.close()

    stats_by_vlan = {row["vlan_id"]: dict(row) for row in ip_stats_raw}
    vlans: list[dict[str, Any]] = []
    for v in vlans_raw:
        st = stats_by_vlan.get(v["id"], {})
        vlans.append(
            {
                **v,
                "total_ips": st.get("total_ips") or 0,
                "belegt_count": st.get("belegt_count") or 0,
                "nicht_erreichbar_count": st.get("nicht_erreichbar_count") or 0,
                "frei_count": st.get("frei_count") or 0,
            }
        )

    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "app_title": get_app_title(),
            "vlans": vlans,
        },
    )


@app.post("/vlans/add")
async def add_vlan(
    name: str = Form(...),
    vlan_id: int = Form(...),
    cidr: str = Form(...),
) -> RedirectResponse:
    clean_name = name.strip()
    clean_cidr = cidr.strip()
    if not clean_name or not clean_cidr:
        raise HTTPException(status_code=400, detail="Name und CIDR sind erforderlich.")

    try:
        network = ipaddress.ip_network(clean_cidr, strict=False)
    except ValueError as exc:
        raise HTTPException(
            status_code=400, detail=f"Ungültiges CIDR-Netz: {exc}"
        ) from exc

    normalized_cidr = str(network)
    conn = get_connection()
    try:
        cur = conn.execute(
            "INSERT INTO vlans (name, vlan_id, cidr) VALUES (?, ?, ?)",
            (clean_name, vlan_id, normalized_cidr),
        )
        conn.commit()
        new_id = cur.lastrowid
    finally:
        conn.close()

    if new_id is not None:
        ensure_subnet_ips(int(new_id), normalized_cidr)
        await scan_vlan(int(new_id))

    return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)


@app.post("/vlans/{vlan_id}/delete")
async def delete_vlan(vlan_id: int) -> RedirectResponse:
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


@app.post("/scan/{vlan_id}")
async def trigger_vlan_scan(vlan_id: int, request: Request) -> RedirectResponse:
    conn = get_connection()
    try:
        existing = conn.execute(
            "SELECT id FROM vlans WHERE id = ?", (vlan_id,)
        ).fetchone()
    finally:
        conn.close()

    if not existing:
        raise HTTPException(status_code=404, detail="VLAN nicht gefunden.")

    await scan_vlan(vlan_id)
    referer = request.headers.get("referer")
    target_url = (
        f"/vlan/{vlan_id}" if referer and f"/vlan/{vlan_id}" in referer else "/"
    )
    return RedirectResponse(url=target_url, status_code=status.HTTP_303_SEE_OTHER)


@app.post("/scan-all")
async def trigger_scan_all() -> RedirectResponse:
    await scan_all_vlans()
    return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)


@app.get("/vlan/{vlan_id}")
async def vlan_detail(
    request: Request,
    vlan_id: int,
    q: str = Query(default=""),
    status_filter: str = Query(default="", alias="status"),
    focus_ip: str = Query(default=""),
) -> Any:
    conn = get_connection()
    try:
        vlan = conn.execute("SELECT * FROM vlans WHERE id = ?", (vlan_id,)).fetchone()
        if not vlan:
            raise HTTPException(status_code=404, detail="VLAN nicht gefunden.")

        sql = "SELECT * FROM ips WHERE vlan_id = ?"
        params: list[Any] = [vlan_id]

        if status_filter in {"belegt", "nicht_erreichbar", "frei"}:
            sql += " AND status = ?"
            params.append(status_filter)

        clean_q = q.strip()
        if clean_q:
            sql += " AND (ip LIKE ? OR COALESCE(dns_hostname, '') LIKE ? OR COALESCE(host_name, '') LIKE ? OR COALESCE(note, '') LIKE ?)"
            like_val = f"%{clean_q}%"
            params.extend([like_val, like_val, like_val, like_val])

        sql += " ORDER BY id ASC"
        ips = [dict(r) for r in conn.execute(sql, params).fetchall()]
    finally:
        conn.close()

    return templates.TemplateResponse(
        request=request,
        name="vlan_detail.html",
        context={
            "app_title": get_app_title(),
            "vlan": dict(vlan),
            "ips": ips,
            "q": clean_q,
            "status_filter": status_filter,
            "focus_ip": focus_ip.strip(),
        },
    )


@app.post("/ips/{ip_id}/release")
async def release_ip(ip_id: int, request: Request) -> RedirectResponse:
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
            SET status = 'frei', fail_count = 0, host_name = NULL, note = NULL
            WHERE id = ?
            """,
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


@app.get("/settings")
async def settings_page(request: Request, saved: int = Query(default=0)) -> Any:
    raw_dns = get_setting("dns_servers", ", ".join(DEFAULT_DNS_SERVERS))
    return templates.TemplateResponse(
        request=request,
        name="settings.html",
        context={
            "app_title": get_app_title(),
            "dns_servers": raw_dns,
            "saved": bool(saved),
        },
    )


@app.post("/settings")
async def save_settings(
    app_title: str = Form(default="ws-ipam"),
    dns_servers: str = Form(default=""),
) -> RedirectResponse:
    clean_title = app_title.strip() or "ws-ipam"
    parts = [
        p.strip()
        for p in dns_servers.replace(";", ",").replace("\n", ",").split(",")
        if p.strip()
    ]
    clean_dns = ", ".join(parts) if parts else ", ".join(DEFAULT_DNS_SERVERS)

    set_setting("app_title", clean_title)
    set_setting("dns_servers", clean_dns)
    return RedirectResponse(
        url="/settings?saved=1", status_code=status.HTTP_303_SEE_OTHER
    )
