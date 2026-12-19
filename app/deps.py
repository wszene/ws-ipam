from __future__ import annotations

import hashlib
import hmac
import logging
import os
from datetime import datetime
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit
from zoneinfo import ZoneInfo

from fastapi import HTTPException, Request
from fastapi.responses import RedirectResponse
from starlette import status

from app.database import get_connection
from app.scanner import (
    DEFAULT_DNS_SERVERS,
    MAX_FAIL_COUNT,
    get_default_dns_servers,
    parse_dns_list,
)

# Zentraler Logger für Web-, Scanner- und PVE-Meldungen
logger = logging.getLogger("ws_ipam")

# Grundlegende Laufzeit- und Anzeige-Konstanten
BACKGROUND_SCAN_INTERVAL = int(os.getenv("BACKGROUND_SCAN_INTERVAL", "300"))
DEFAULT_MAX_FAIL_COUNT = MAX_FAIL_COUNT
DEFAULT_APP_SUBTITLE = "Das WS-Home IPAM"
SCAN_INTERVAL_PRESETS = {300, 600, 1200, 1800, 3600}
BERLIN_TZ = ZoneInfo("Europe/Berlin")

# Konfiguration für optionale Session-basierte Authentifizierung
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


def auth_is_active() -> bool:
    """Prüft, ob der Login-Schutz aktiv ist und ein Passwort hinterlegt wurde."""
    return AUTH_ENABLED and bool(AUTH_PASSWORD)


def make_auth_token(username: str) -> str:
    """Erstellt ein HMAC-SHA256-signiertes Session-Token für den Cookie."""
    sig = hmac.new(
        SESSION_SECRET.encode("utf-8"),
        username.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"{username}:{sig}"


def verify_login_credentials(username: str, password: str) -> bool:
    """Prüft Benutzername und Passwort zeitkonstant bei aktivem Login-Schutz."""
    if not auth_is_active():
        return True
    return username.strip() == AUTH_USER and hmac.compare_digest(
        password, AUTH_PASSWORD
    )


def is_authenticated(request: Request) -> bool:
    """Prüft das Session-Cookie des Requests auf Gültigkeit."""
    if not auth_is_active():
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


def require_auth(request: Request) -> RedirectResponse | None:
    """Leitet nicht authentifizierte Requests auf /login um."""
    if not is_authenticated(request):
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    return None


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
    """Gibt den konfigurierten Untertitel für den Header zurück."""
    subtitle = get_setting("app_subtitle", DEFAULT_APP_SUBTITLE).strip()
    return subtitle or DEFAULT_APP_SUBTITLE


def get_scan_interval_seconds() -> int:
    """Liefert das globale Hintergrund-Scan-Intervall in Sekunden (10..86400)."""
    fallback = max(10, BACKGROUND_SCAN_INTERVAL)
    raw = get_setting("scan_interval_seconds", str(fallback)).strip()
    try:
        val = int(raw)
    except ValueError:
        return fallback
    return max(10, min(86400, val))


def format_scan_interval_label(seconds: int) -> str:
    """Formatiert das Scan-Intervall kompakt für die Oberfläche (z. B. 'alle 5 min')."""
    if seconds % 60 == 0:
        return f"alle {seconds // 60} min"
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
    """Liefert die globale Schwelle für aufeinanderfolgende Scan-Fehler."""
    fallback = max(1, DEFAULT_MAX_FAIL_COUNT)
    raw = get_setting("max_fail_count", str(fallback)).strip()
    try:
        val = int(raw)
    except ValueError:
        return fallback
    return max(1, min(100, val))


def get_active_default_dns() -> list[str]:
    """Liefert die aktuell gültigen Standard-DNS-Server des Scanners."""
    return get_default_dns_servers()


def get_available_dns_options() -> list[str]:
    """Liefert die auswählbaren DNS-Server für neue oder bearbeitete VLANs."""
    raw = get_setting("dns_servers", "")
    opts = parse_dns_list(raw)
    return opts if opts else get_active_default_dns()


def parse_bool_flag(raw: str | None) -> int:
    """Wandelt HTML-Checkbox-Werte zuverlässig in 1 oder 0 um."""
    if raw is None:
        return 0
    return 1 if str(raw).strip().lower() in {"1", "true", "on", "yes"} else 0


def parse_optional_positive_int(
    raw: str | None, *, min_val: int, max_val: int, label: str
) -> int | None:
    """Wandelt ein optionales VLAN-Override in int um; leer oder 0 = Global."""
    cleaned = (raw or "").strip()
    if not cleaned:
        return None
    try:
        val = int(cleaned)
    except ValueError as exc:
        raise HTTPException(
            status_code=400, detail=f"Ungültiger Wert für {label}: {exc}"
        ) from exc
    if val == 0:
        return None
    if not (min_val <= val <= max_val):
        raise HTTPException(
            status_code=400,
            detail=f"{label} muss 0 (Global) oder zwischen {min_val} und {max_val} liegen.",
        )
    return val


def parse_optional_pve_cluster_id(raw: str | None) -> int | None:
    """Prüft eine optionale PVE-Cluster-ID und gibt sie nur bei DB-Treffer zurück."""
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


def normalize_pve_base_url(raw_url: str) -> str:
    """Bereinigt eine PVE-API-URL und erzwingt ein gültiges HTTP(S)-Schema."""
    cleaned = (raw_url or "").strip().rstrip("/")
    if not cleaned:
        raise HTTPException(status_code=400, detail="PVE-API-URL ist erforderlich.")
    if not cleaned.startswith(("http://", "https://")):
        raise HTTPException(
            status_code=400,
            detail="PVE-API-URL muss mit http:// oder https:// beginnen.",
        )
    return cleaned


def settings_redirect(message: str, is_error: bool = False) -> RedirectResponse:
    """Leitet nach PVE-Aktionen per PRG-Pattern zurück auf /settings."""
    err_flag = "1" if is_error else "0"
    url = f"/settings?pve_err={err_flag}&pve_msg={quote(message)}"
    return RedirectResponse(url=url, status_code=status.HTTP_303_SEE_OTHER)


def append_saved_params(target_url: str, saved_ip: str) -> str:
    """Hängt saved=1 und saved_ip an und erhält bestehende Query-Parameter."""
    parts = urlsplit(target_url)
    query_items = [
        (k, v)
        for k, v in parse_qsl(parts.query, keep_blank_values=True)
        if k not in {"saved", "saved_ip"}
    ]
    query_items.append(("saved", "1"))
    if saved_ip:
        query_items.append(("saved_ip", saved_ip))
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urlencode(query_items), parts.fragment)
    )


def append_scan_redirect_params(
    target_url: str,
    *,
    scanned: str = "",
    scanned_vlan: int | None = None,
    scan_error: bool = False,
    scan_msg: str = "",
) -> str:
    """Setzt Scan-Erfolg oder -Fehler als Query-Parameter ohne Verlust bestehender Filter."""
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
            # Fehlermeldung begrenzen, damit URLs und Redirect-Header schlank bleiben
            query_items.append(("scan_msg", scan_msg[:220]))
    else:
        if scanned:
            query_items.append(("scanned", scanned))
        if scanned_vlan is not None:
            query_items.append(("scanned_vlan", str(scanned_vlan)))
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urlencode(query_items), parts.fragment)
    )


def base_template_context(request: Request, **extra: Any) -> dict[str, Any]:
    """Baut den gemeinsamen Template-Kontext inklusive Request und Branding auf."""
    templates = request.app.state.templates
    return {
        "request": request,
        "templates": templates,
        "app_title": get_app_title(),
        "app_subtitle": get_app_subtitle(),
        **extra,
    }
