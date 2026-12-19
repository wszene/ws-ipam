from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import os
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit, urlunsplit
from zoneinfo import ZoneInfo

from fastapi import FastAPI, Form, HTTPException, Query, Request
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette import status

from app.database import get_connection, init_db, list_pve_clusters
from app.scanner import (
    DEFAULT_DNS_SERVERS,
    MAX_FAIL_COUNT,
    ensure_subnet_ips,
    get_configured_dns_servers,
    get_default_dns_servers,
    parse_dns_list,
    parse_target_ips,
    scan_all_vlans,
    scan_vlan,
)

# Optionales PVE-Modul (app/pve.py)
try:
    from app.pve import (  # type: ignore[import-not-found]
        attach_pve_metadata,
        sync_all_pve_clusters,
        sync_pve_cluster,
        test_pve_cluster_connection,
    )
except ImportError:
    attach_pve_metadata = None  # type: ignore[assignment]
    sync_all_pve_clusters = None  # type: ignore[assignment]
    sync_pve_cluster = None  # type: ignore[assignment]
    test_pve_cluster_connection = None  # type: ignore[assignment]

logger = logging.getLogger("ws_ipam")

# Standardwerte und Konstanten für Scanner, Zeitzone und Authentifizierung
BACKGROUND_SCAN_INTERVAL = int(os.getenv("BACKGROUND_SCAN_INTERVAL", "300"))
DEFAULT_MAX_FAIL_COUNT = MAX_FAIL_COUNT
DEFAULT_APP_SUBTITLE = "Das WS-Home IPAM"
SCAN_INTERVAL_PRESETS = {300, 600, 1200, 1800, 3600}
BERLIN_TZ = ZoneInfo("Europe/Berlin")

AUTH_ENABLED = os.getenv("AUTH_ENABLED", "false").strip().lower() in {
    "1",
    "true",
    "yes",
    "on",
}
AUTH_USER = os.getenv("AUTH_USER", os.getenv("APP_USERNAME", "admin")).strip()
AUTH_PASSWORD = os.getenv("AUTH_PASSWORD", os.getenv("APP_PASSWORD", ""))
SESSION_SECRET = (
    os.getenv("SESSION_SECRET", os.getenv("APP_SECRET", "ws-ipam-change-me"))
    .split("#", 1)[0]
    .strip()
)
SESSION_MAX_AGE_SECONDS = int(os.getenv("SESSION_MAX_AGE_SECONDS", "86400"))
AUTH_COOKIE_NAME = "ws_ipam_session"


# --- Authentifizierungs-Hilfsfunktionen ---


def _auth_is_active() -> bool:
    """Prüft, ob der Login-Schutz aktiv ist und ein Passwort hinterlegt wurde."""
    return AUTH_ENABLED and bool(AUTH_PASSWORD)


def _make_auth_token(username: str) -> str:
    """Erstellt ein signiertes Session-Token per HMAC-SHA256."""
    sig = hmac.new(
        SESSION_SECRET.encode("utf-8"),
        username.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"{username}:{sig}"


def _is_authenticated(request: Request) -> bool:
    """Prüft das Session-Cookie des Requests auf Gültigkeit."""
    if not _auth_is_active():
        return True
    token = request.cookies.get(AUTH_COOKIE_NAME, "")
    if ":" not in token:
        return False
    username, sig = token.split(":", 1)
    expected_sig = hmac.new(
        SESSION_SECRET.encode("utf-8"),
        username.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(username, AUTH_USER) and hmac.compare_digest(
        sig, expected_sig
    )


def _require_auth(request: Request) -> RedirectResponse | None:
    """Leitet nicht authentifizierte Nutzer auf /login weiter."""
    if not _is_authenticated(request):
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    return None


# --- Einstellungen & Formatierungshelfer ---


def get_setting(key: str, default: str = "") -> str:
    """Liest einen Konfigurationswert aus der SQLite-Tabelle settings."""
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
    """Speichert oder aktualisiert einen Konfigurationswert in der Datenbank."""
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
    """Gibt den konfigurierten Toolnamen oder den Standardwert zurück."""
    title = get_setting("app_title", "ws-ipam").strip()
    return title or "ws-ipam"


def get_app_subtitle() -> str:
    """Gibt den konfigurierten Header-Subtitle oder den Standardwert zurück."""
    subtitle = get_setting("app_subtitle", DEFAULT_APP_SUBTITLE).strip()
    return subtitle or DEFAULT_APP_SUBTITLE


def get_scan_interval_seconds() -> int:
    """Liefert das aktive Hintergrund-Scan-Intervall in Sekunden (10..86400)."""
    fallback = max(10, BACKGROUND_SCAN_INTERVAL)
    raw = get_setting("scan_interval_seconds", str(fallback)).strip()
    try:
        val = int(raw)
    except ValueError:
        return fallback
    return max(10, min(86400, val))


def format_scan_interval_label(seconds: int) -> str:
    """Formatiert Sekunden als kompakte Anzeige (z. B. 'alle 5 min' oder 'alle 45 s')."""
    if seconds % 60 == 0:
        minutes = seconds // 60
        return f"alle {minutes} min"
    return f"alle {seconds} s"


def format_last_scan(raw_iso: str | None) -> str:
    """Formatiert einen ISO-Zeitstempel in deutscher Ortszeit (Europe/Berlin)."""
    if not raw_iso:
        return "noch keiner"
    cleaned = str(raw_iso).strip()
    if not cleaned:
        return "noch keiner"
    try:
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is not None:
            dt = dt.astimezone(BERLIN_TZ)
        return dt.strftime("%d.%m.%Y - %H:%M Uhr")
    except ValueError:
        return cleaned


def get_max_fail_count_setting() -> int:
    """Liefert die konfigurierte Schwelle für aufeinanderfolgende Scan-Fehler."""
    fallback = max(1, DEFAULT_MAX_FAIL_COUNT)
    raw = get_setting("max_fail_count", str(fallback)).strip()
    try:
        val = int(raw)
    except ValueError:
        return fallback
    return max(1, min(100, val))


def get_active_default_dns() -> list[str]:
    """Liefert die aktuell gültigen Standard-DNS-Server."""
    return get_default_dns_servers()


def get_available_dns_options() -> list[str]:
    """Liefert die auswählbaren DNS-Server für neue oder bearbeitete VLANs."""
    raw = get_setting("dns_servers", "")
    opts = parse_dns_list(raw)
    return opts if opts else get_active_default_dns()


def _parse_bool_flag(raw: str | None) -> int:
    """Wandelt Formular-Checkbox-Werte zuverlässig in 1 oder 0 um."""
    if raw is None:
        return 0
    return 1 if str(raw).strip().lower() in {"1", "true", "on", "yes"} else 0


def _parse_optional_pve_cluster_id(raw: str | None) -> int | None:
    """Wandelt eine optionale PVE-Cluster-ID in int oder None um."""
    cleaned = (raw or "").strip()
    if not cleaned:
        return None
    try:
        cluster_id = int(cleaned)
    except ValueError:
        return None
    if cluster_id <= 0:
        return None

    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT id FROM pve_clusters WHERE id = ?", (cluster_id,)
        ).fetchone()
    finally:
        conn.close()
    return cluster_id if row else None


def _normalize_pve_base_url(raw_url: str) -> str:
    """Bereinigt eine PVE-URL (ohne trailing Slash)."""
    cleaned = (raw_url or "").strip().rstrip("/")
    if not cleaned:
        raise HTTPException(status_code=400, detail="PVE-API-URL ist erforderlich.")
    if not cleaned.startswith(("http://", "https://")):
        raise HTTPException(
            status_code=400,
            detail="PVE-API-URL muss mit http:// oder https:// beginnen.",
        )
    return cleaned


def _settings_redirect(message: str, is_error: bool = False) -> RedirectResponse:
    """Leitet sauber mit PRG-Feedback zurück auf /settings."""
    err_flag = "1" if is_error else "0"
    url = f"/settings?pve_err={err_flag}&pve_msg={quote(message)}"
    return RedirectResponse(url=url, status_code=status.HTTP_303_SEE_OTHER)


def _append_saved_params(target_url: str, saved_ip: str) -> str:
    """Fügt saved=1 und saved_ip an eine Ziel-URL an, ohne bestehende Parameter zu verlieren."""
    parts = urlsplit(target_url)
    query_items = [
        (k, v)
        for k, v in parse_qsl(parts.query, keep_blank_values=True)
        if k not in {"saved", "saved_ip"}
    ]
    query_items.append(("saved", "1"))
    if saved_ip:
        query_items.append(("saved_ip", saved_ip))
    new_query = urlencode(query_items)
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, new_query, parts.fragment)
    )


def _append_scan_redirect_params(
    target_url: str,
    *,
    scanned: str = "",
    scanned_vlan: int | None = None,
    scan_error: bool = False,
    scan_msg: str = "",
) -> str:
    """Setzt Scan-Statusparameter sauber ohne Verlust bestehender Query-Parameter."""
    parts = urlsplit(target_url)
    query_items = [
        (k, v)
        for k, v in parse_qsl(parts.query, keep_blank_values=True)
        if k
        not in {
            "scanned",
            "scanned_vlan",
            "scan_error",
            "scan_msg",
            "saved",
            "saved_ip",
        }
    ]
    if scan_error:
        query_items.append(("scan_error", "1"))
        if scan_msg:
            query_items.append(("scan_msg", scan_msg[:220]))
    else:
        if scanned:
            query_items.append(("scanned", scanned))
        if scanned_vlan is not None:
            query_items.append(("scanned_vlan", str(scanned_vlan)))
    new_query = urlencode(query_items)
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, new_query, parts.fragment)
    )


# --- Hintergrund-Scanner & App-Lebenszyklus ---


async def _background_scanner_loop() -> None:
    """Führt in konfigurierbaren Intervallen einen Scan aller VLANs aus."""
    while True:
        interval = get_scan_interval_seconds()
        await asyncio.sleep(interval)
        try:
            await scan_all_vlans(default_dns_servers=get_active_default_dns())
        except Exception as exc:
            logger.exception("Hintergrund-Scan fehlgeschlagen: %s", exc)
        if callable(sync_all_pve_clusters):
            try:
                await asyncio.to_thread(sync_all_pve_clusters)
            except Exception as exc:
                logger.exception("PVE-Hintergrund-Sync fehlgeschlagen: %s", exc)


@asynccontextmanager
async def lifespan(_: FastAPI):
    """Initialisiert die Datenbank beim Start und verwaltet den Scanner-Task."""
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


# --- Login & Logout ---


@app.get("/login")
async def login_page(request: Request) -> Any:
    """Zeigt die Login-Seite an oder leitet bei aktiver Session auf / weiter."""
    if _auth_is_active() and _is_authenticated(request):
        return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={
            "app_title": get_app_title(),
            "app_subtitle": get_app_subtitle(),
            "error": "",
        },
    )


@app.post("/login")
async def login_submit(
    request: Request,
    username: str = Form(default=""),
    password: str = Form(default=""),
) -> Any:
    """Prüft die Zugangsdaten und setzt bei Erfolg das Session-Cookie."""
    clean_user = username.strip()
    if _auth_is_active():
        if clean_user != AUTH_USER or not hmac.compare_digest(password, AUTH_PASSWORD):
            return templates.TemplateResponse(
                request=request,
                name="login.html",
                context={
                    "app_title": get_app_title(),
                    "app_subtitle": get_app_subtitle(),
                    "error": "Benutzername oder Passwort ist falsch.",
                },
                status_code=status.HTTP_401_UNAUTHORIZED,
            )

    response = RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
    response.set_cookie(
        AUTH_COOKIE_NAME,
        _make_auth_token(clean_user or AUTH_USER),
        max_age=SESSION_MAX_AGE_SECONDS,
        httponly=True,
        samesite="lax",
        path="/",
    )
    return response


@app.post("/logout")
async def logout(request: Request) -> RedirectResponse:
    """Löscht Session- und Auth-Cookies und leitet auf /login weiter."""
    try:
        if "session" in request.scope:
            request.session.clear()
    except Exception:
        pass
    response = RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    response.delete_cookie(AUTH_COOKIE_NAME, path="/", samesite="lax")
    response.delete_cookie("session", path="/", samesite="lax")
    return response


# --- Übersicht & VLAN-Verwaltung ---


@app.get("/")
async def index(
    request: Request,
    added: int = Query(default=0),
    scanned: str = Query(default=""),
    scanned_vlan: int | None = Query(default=None),
    scan_error: int = Query(default=0),
    scan_msg: str = Query(default=""),
) -> Any:
    """Lädt alle VLANs samt IP-Kacheln und Statuszählern für die Startseite."""
    redirect = _require_auth(request)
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
        belegt_count = sum(1 for x in v_ips if x["status"] == "belegt")
        nicht_erreichbar_count = sum(
            1 for x in v_ips if x["status"] == "nicht_erreichbar"
        )
        frei_count = sum(1 for x in v_ips if x["status"] == "frei")
        vlan_dns = parse_dns_list(v.get("dns_servers"))
        last_scan_display = format_last_scan(v.get("last_scan"))
        pve_enabled = int(v.get("pve_enabled") or 0)
        pve_cluster_id = v.get("pve_cluster_id")
        pve_cluster_name = (
            pve_cluster_names.get(int(pve_cluster_id))
            if pve_cluster_id is not None
            else None
        )
        vlans.append(
            {
                **v,
                "pve_enabled": pve_enabled,
                "pve_cluster_id": pve_cluster_id,
                "pve_cluster_name": pve_cluster_name,
                "vlan_dns_list": vlan_dns,
                "last_scan_display": last_scan_display,
                "ips": v_ips,
                "total_ips": len(v_ips),
                "belegt_count": belegt_count,
                "nicht_erreichbar_count": nicht_erreichbar_count,
                "frei_count": frei_count,
            }
        )

    interval_sec = get_scan_interval_seconds()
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


@app.post("/vlans/add")
async def add_vlan(
    request: Request,
    name: str = Form(...),
    vlan_id: int | None = Form(default=None),
    cidr: str = Form(...),
    dns_servers: list[str] = Form(default=[]),
    pve_enabled: str = Form(default=""),
    pve_cluster_id: str = Form(default=""),
) -> RedirectResponse:
    """Legt einen neuen VLAN-/IP-Bereich an, erzeugt die IPs und startet einen Scan."""
    redirect = _require_auth(request)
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
    pve_flag = _parse_bool_flag(pve_enabled)
    parsed_cluster_id = _parse_optional_pve_cluster_id(pve_cluster_id)

    conn = get_connection()
    try:
        cur = conn.execute(
            """
            INSERT INTO vlans (name, vlan_id, cidr, dns_servers, pve_enabled, pve_cluster_id)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                clean_name,
                vlan_id,
                normalized_target,
                selected_dns,
                pve_flag,
                parsed_cluster_id,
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


@app.post("/vlans/{vlan_id}/delete")
async def delete_vlan(request: Request, vlan_id: int) -> RedirectResponse:
    """Löscht einen VLAN-/IP-Bereich inklusive aller zugehörigen IP-Einträge."""
    redirect = _require_auth(request)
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


@app.post("/vlans/{vlan_id}/update")
async def update_vlan(
    request: Request,
    vlan_id: int,
    name: str = Form(...),
    vlan_tag: str = Form(default=""),
    cidr: str = Form(...),
    dns_servers: list[str] = Form(default=[]),
    pve_enabled: str = Form(default=""),
    pve_cluster_id: str = Form(default=""),
) -> RedirectResponse:
    """Aktualisiert Name, VLAN-Tag, CIDR/Bereich, DNS und PVE-Optionen eines VLANs."""
    redirect = _require_auth(request)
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
    pve_flag = _parse_bool_flag(pve_enabled)
    parsed_cluster_id = _parse_optional_pve_cluster_id(pve_cluster_id)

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
                pve_enabled = ?, pve_cluster_id = ?
            WHERE id = ?
            """,
            (
                clean_name,
                parsed_vlan_id,
                normalized_target,
                selected_dns,
                pve_flag,
                parsed_cluster_id,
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


# --- Scan-Aktionen ---


@app.post("/scan/{vlan_id}")
async def trigger_vlan_scan(vlan_id: int, request: Request) -> RedirectResponse:
    """Startet einen sofortigen Scan für ein einzelnes VLAN mit Fehlerbehandlung."""
    redirect = _require_auth(request)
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

    referer = request.headers.get("referer")
    on_detail = bool(referer and f"/vlan/{vlan_id}" in referer)

    try:
        await scan_vlan(vlan_id, default_dns_servers=get_active_default_dns())
    except Exception as exc:
        logger.exception("Scan für VLAN %s fehlgeschlagen", vlan_id)
        err_text = f"Scan für VLAN #{vlan_id} fehlgeschlagen: {exc}"
        target = _append_scan_redirect_params(
            f"/vlan/{vlan_id}" if on_detail else "/",
            scan_error=True,
            scan_msg=err_text,
        )
        return RedirectResponse(url=target, status_code=status.HTTP_303_SEE_OTHER)

    if on_detail:
        target = _append_scan_redirect_params(f"/vlan/{vlan_id}", scanned="1")
    else:
        target = _append_scan_redirect_params("/", scanned="vlan", scanned_vlan=vlan_id)
    return RedirectResponse(url=target, status_code=status.HTTP_303_SEE_OTHER)


@app.post("/scan-all")
async def trigger_scan_all(request: Request) -> RedirectResponse:
    """Startet einen Scan über alle konfigurierten VLANs/Subnetze mit Fehlerbehandlung."""
    redirect = _require_auth(request)
    if redirect:
        return redirect

    try:
        await scan_all_vlans(default_dns_servers=get_active_default_dns())
    except Exception as exc:
        logger.exception("Scan über alle Netze fehlgeschlagen")
        target = _append_scan_redirect_params(
            "/",
            scan_error=True,
            scan_msg=f"Scan über alle Netze fehlgeschlagen: {exc}",
        )
        return RedirectResponse(url=target, status_code=status.HTTP_303_SEE_OTHER)

    return RedirectResponse(
        url=_append_scan_redirect_params("/", scanned="all"),
        status_code=status.HTTP_303_SEE_OTHER,
    )


# --- VLAN-Detailansicht & IP-Aktionen ---


@app.get("/vlan/{vlan_id}")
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
    """Zeigt die gefilterte IP-Tabelle und Host-Details eines VLANs an."""
    redirect = _require_auth(request)
    if redirect:
        return redirect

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
            display_dns = auto_dns or manual_dns
            ips.append(
                {
                    **item,
                    "is_static": int(item.get("is_static") or 0),
                    "auto_dns": auto_dns,
                    "manual_dns": manual_dns,
                    "display_dns": display_dns,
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


@app.post("/ips/{ip_id}/update")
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
    """Speichert manuelle Host-, MAC-, Statik- und Verkabelungsdaten für einen IP-Eintrag."""
    redirect = _require_auth(request)
    if redirect:
        return redirect

    static_flag = _parse_bool_flag(is_static)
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
            url=_append_saved_params(referer, ip_str),
            status_code=status.HTTP_303_SEE_OTHER,
        )
    return RedirectResponse(
        url=f"/vlan/{row['vlan_id']}?focus_ip={ip_str}&saved=1&saved_ip={ip_str}#ip-{ip_str.replace('.', '-')}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@app.post("/ips/{ip_id}/release")
async def release_ip(ip_id: int, request: Request) -> RedirectResponse:
    """Setzt eine als 'nicht_erreichbar' markierte IP manuell wieder auf 'frei'."""
    redirect = _require_auth(request)
    if redirect:
        return redirect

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
            SET status = 'frei', fail_count = 0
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


# --- Einstellungen ---


@app.get("/settings")
async def settings_page(
    request: Request,
    saved: int = Query(default=0),
    pve_msg: str = Query(default=""),
    pve_err: int = Query(default=0),
) -> Any:
    """Zeigt die Einstellungsseite inklusive Proxmox-VE-Cluster-Verwaltung an."""
    redirect = _require_auth(request)
    if redirect:
        return redirect

    raw_defaults = get_setting("default_dns_servers", ", ".join(DEFAULT_DNS_SERVERS))
    raw_dns = get_setting("dns_servers", ", ".join(DEFAULT_DNS_SERVERS))
    pve_clusters = [dict(r) for r in list_pve_clusters(only_enabled=False)]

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


@app.post("/settings")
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
    redirect = _require_auth(request)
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


# --- Proxmox-VE-Cluster-Verwaltung ---


@app.post("/settings/pve-clusters/add")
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
    """Legt einen neuen PVE-Cluster inklusive eigenem API-Token an."""
    redirect = _require_auth(request)
    if redirect:
        return redirect

    clean_name = name.strip()
    clean_url = _normalize_pve_base_url(base_url)
    clean_token_id = api_token_id.strip()
    clean_secret = api_token_secret.strip()
    clean_timeout = max(2, min(120, int(timeout_seconds or 10)))
    verify_flag = _parse_bool_flag(verify_ssl)
    enabled_flag = _parse_bool_flag(enabled)

    if not clean_name or not clean_token_id or not clean_secret:
        return _settings_redirect(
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
        return _settings_redirect(
            f"PVE-Cluster konnte nicht gespeichert werden: {exc}", is_error=True
        )
    finally:
        conn.close()

    return _settings_redirect(f"PVE-Cluster „{clean_name}“ angelegt.")


@app.post("/settings/pve-clusters/{cluster_id}/update")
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
    """Aktualisiert einen bestehenden PVE-Cluster; leeres Secret behält den Altstand."""
    redirect = _require_auth(request)
    if redirect:
        return redirect

    clean_name = name.strip()
    clean_url = _normalize_pve_base_url(base_url)
    clean_token_id = api_token_id.strip()
    clean_secret = api_token_secret.strip()
    clean_timeout = max(2, min(120, int(timeout_seconds or 10)))
    verify_flag = _parse_bool_flag(verify_ssl)
    enabled_flag = _parse_bool_flag(enabled)

    if not clean_name or not clean_token_id:
        return _settings_redirect("Name und Token-ID sind erforderlich.", is_error=True)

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
        return _settings_redirect(
            f"PVE-Cluster konnte nicht aktualisiert werden: {exc}", is_error=True
        )
    finally:
        conn.close()

    return _settings_redirect(f"PVE-Cluster „{clean_name}“ aktualisiert.")


@app.post("/settings/pve-clusters/{cluster_id}/delete")
async def delete_pve_cluster(cluster_id: int, request: Request) -> RedirectResponse:
    """Löscht einen PVE-Cluster (Cache-Einträge fallen per Foreign Key mit weg)."""
    redirect = _require_auth(request)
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

    return _settings_redirect(f"PVE-Cluster „{cluster_name}“ gelöscht.")


@app.post("/settings/pve-clusters/{cluster_id}/test")
async def test_pve_cluster(cluster_id: int, request: Request) -> RedirectResponse:
    """Testet den lesenden API-Zugriff eines einzelnen PVE-Clusters."""
    redirect = _require_auth(request)
    if redirect:
        return redirect

    if not callable(test_pve_cluster_connection):
        return _settings_redirect(
            "Modul app/pve.py ist noch nicht angelegt.", is_error=True
        )

    try:
        info = await asyncio.to_thread(test_pve_cluster_connection, cluster_id)
        return _settings_redirect(f"PVE-Verbindungstest OK: {info}", is_error=False)
    except Exception as exc:
        return _settings_redirect(
            f"PVE-Verbindungstest fehlgeschlagen: {exc}", is_error=True
        )


@app.post("/settings/pve-clusters/{cluster_id}/sync")
async def sync_single_pve_cluster(
    cluster_id: int, request: Request
) -> RedirectResponse:
    """Synchronisiert das Inventar eines einzelnen PVE-Clusters in den Cache."""
    redirect = _require_auth(request)
    if redirect:
        return redirect

    if not callable(sync_pve_cluster):
        return _settings_redirect(
            "Modul app/pve.py ist noch nicht angelegt.", is_error=True
        )

    try:
        summary = await asyncio.to_thread(sync_pve_cluster, cluster_id)
        return _settings_redirect(f"PVE-Sync abgeschlossen: {summary}", is_error=False)
    except Exception as exc:
        return _settings_redirect(f"PVE-Sync fehlgeschlagen: {exc}", is_error=True)


@app.post("/settings/pve-clusters/sync-all")
async def sync_all_pve_clusters_route(request: Request) -> RedirectResponse:
    """Synchronisiert alle aktiven PVE-Cluster in den Cache."""
    redirect = _require_auth(request)
    if redirect:
        return redirect

    if not callable(sync_all_pve_clusters):
        return _settings_redirect(
            "Modul app/pve.py ist noch nicht angelegt.", is_error=True
        )

    try:
        summary = await asyncio.to_thread(sync_all_pve_clusters)
        return _settings_redirect(
            f"Alle PVE-Cluster synchronisiert: {summary}", is_error=False
        )
    except Exception as exc:
        return _settings_redirect(f"PVE-Sync fehlgeschlagen: {exc}", is_error=True)
