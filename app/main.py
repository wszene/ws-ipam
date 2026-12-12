import asyncio
import hashlib
import hmac
import os
from contextlib import asynccontextmanager
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from itsdangerous import BadSignature, SignatureExpired, TimestampSigner
from app.database import get_connection, init_db
from app.scanner import ensure_subnet_ips, scan_all_vlans, scan_vlan

SCAN_INTERVAL = int(os.getenv("SCAN_INTERVAL_SECONDS", "300"))
AUTH_ENABLED = os.getenv("AUTH_ENABLED", "false").lower() in ("1", "true", "yes", "on")
AUTH_USER = os.getenv("AUTH_USER", "admin")
AUTH_PASSWORD = os.getenv("AUTH_PASSWORD", "")
SESSION_SECRET = os.getenv("SESSION_SECRET", "dev-insecure-change-me")
SESSION_MAX_AGE = int(os.getenv("SESSION_MAX_AGE_SECONDS", "86400"))
COOKIE_NAME = "ws_ipam_session"

signer = TimestampSigner(SESSION_SECRET)


def make_session_token(username: str) -> str:
    digest = hashlib.sha256(f"{username}:{AUTH_PASSWORD}".encode("utf-8")).hexdigest()[
        :16
    ]
    payload = f"{username}|{digest}".encode("utf-8")
    return signer.sign(payload).decode("utf-8")


def is_authenticated(request: Request) -> bool:
    if not AUTH_ENABLED:
        return True
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return False
    try:
        raw = signer.unsign(token, max_age=SESSION_MAX_AGE).decode("utf-8")
        username, digest = raw.split("|", 1)
        expected_digest = hashlib.sha256(
            f"{AUTH_USER}:{AUTH_PASSWORD}".encode("utf-8")
        ).hexdigest()[:16]
        return hmac.compare_digest(username, AUTH_USER) and hmac.compare_digest(
            digest, expected_digest
        )
    except (BadSignature, SignatureExpired, ValueError):
        return False


def verify_credentials(username: str, password: str) -> bool:
    if not AUTH_PASSWORD:
        return False
    user_ok = hmac.compare_digest(username, AUTH_USER)
    pass_ok = hmac.compare_digest(password, AUTH_PASSWORD)
    return user_ok and pass_ok


async def background_scanner() -> None:
    while True:
        try:
            await scan_all_vlans()
        except Exception as exc:
            print(f"[Scanner-Fehler] {exc}")
        await asyncio.sleep(SCAN_INTERVAL)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    task = asyncio.create_task(background_scanner())
    yield
    task.cancel()


app = FastAPI(title="ws-ipam", lifespan=lifespan)
app.mount("/static", StaticFiles(directory="app/static"), name="static")
templates = Jinja2Templates(directory="app/templates")


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    if is_authenticated(request):
        return RedirectResponse(url="/", status_code=303)
    return templates.TemplateResponse("login.html", {"request": request, "error": None})


@app.post("/login")
async def login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
):
    if not verify_credentials(username.strip(), password):
        return templates.TemplateResponse(
            "login.html",
            {"request": request, "error": "Benutzername oder Passwort ist falsch."},
            status_code=401,
        )

    response = RedirectResponse(url="/", status_code=303)
    response.set_cookie(
        key=COOKIE_NAME,
        value=make_session_token(AUTH_USER),
        max_age=SESSION_MAX_AGE,
        httponly=True,
        samesite="lax",
    )
    return response


@app.post("/logout")
async def logout():
    response = RedirectResponse(url="/login", status_code=303)
    response.delete_cookie(key=COOKIE_NAME)
    return response


@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    if not is_authenticated(request):
        return RedirectResponse(url="/login", status_code=303)

    conn = get_connection()
    vlans = conn.execute(
        "SELECT * FROM vlans ORDER BY COALESCE(vlan_id, 9999), name"
    ).fetchall()

    subnets = []
    for vlan in vlans:
        rows = conn.execute(
            "SELECT * FROM ips WHERE vlan_id = ?",
            (vlan["id"],),
        ).fetchall()
        rows = sorted(
            rows, key=lambda r: tuple(int(part) for part in r["ip"].split("."))
        )

        stats = {"frei": 0, "belegt": 0, "nicht_erreichbar": 0}
        tiles = []
        for r in rows:
            st = r["status"] if r["status"] in stats else "frei"
            stats[st] += 1
            label = r["custom_hostname"] or r["dns_hostname"] or r["note"] or ""
            tiles.append(
                {
                    "ip": r["ip"],
                    "last_octet": f".{r['ip'].split('.')[-1]}",
                    "status": st,
                    "fail_count": r["fail_count"],
                    "label": label,
                }
            )

        subnets.append(
            {
                "vlan": vlan,
                "stats": stats,
                "tiles": tiles,
            }
        )

    conn.close()
    return templates.TemplateResponse(
        "index.html",
        {
            "request": request,
            "subnets": subnets,
            "scan_interval": SCAN_INTERVAL,
            "auth_enabled": AUTH_ENABLED,
        },
    )


@app.get("/vlan/{vlan_id}", response_class=HTMLResponse)
async def vlan_detail(
    request: Request,
    vlan_id: int,
    status: str = "",
    q: str = "",
    focus_ip: str = "",
):
    if not is_authenticated(request):
        return RedirectResponse(url="/login", status_code=303)

    conn = get_connection()
    vlan = conn.execute("SELECT * FROM vlans WHERE id = ?", (vlan_id,)).fetchone()
    if not vlan:
        conn.close()
        return RedirectResponse(url="/", status_code=303)

    all_rows = conn.execute(
        "SELECT * FROM ips WHERE vlan_id = ?",
        (vlan["id"],),
    ).fetchall()
    conn.close()

    all_rows = sorted(
        all_rows, key=lambda r: tuple(int(part) for part in r["ip"].split("."))
    )

    stats = {"frei": 0, "belegt": 0, "nicht_erreichbar": 0}
    for r in all_rows:
        if r["status"] in stats:
            stats[r["status"]] += 1

    needle = q.strip().lower()
    filtered_ips = []
    for r in all_rows:
        if status and r["status"] != status:
            continue
        if needle:
            haystack = " ".join(
                [
                    r["ip"] or "",
                    r["dns_hostname"] or "",
                    r["custom_hostname"] or "",
                    r["note"] or "",
                ]
            ).lower()
            if needle not in haystack:
                continue
        filtered_ips.append(r)

    return templates.TemplateResponse(
        "vlan_detail.html",
        {
            "request": request,
            "vlan": vlan,
            "ips": filtered_ips,
            "stats": stats,
            "status_filter": status,
            "query": q,
            "focus_ip": focus_ip.strip(),
            "scan_interval": SCAN_INTERVAL,
            "auth_enabled": AUTH_ENABLED,
        },
    )


@app.post("/vlans/add")
async def add_vlan(
    request: Request,
    name: str = Form(...),
    vlan_tag: int | None = Form(None),
    cidr: str = Form(...),
):
    if not is_authenticated(request):
        return RedirectResponse(url="/login", status_code=303)

    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "INSERT OR IGNORE INTO vlans (name, vlan_id, cidr) VALUES (?, ?, ?)",
        (name.strip(), vlan_tag, cidr.strip()),
    )
    conn.commit()
    row = cur.execute(
        "SELECT id, cidr FROM vlans WHERE cidr = ?", (cidr.strip(),)
    ).fetchone()
    conn.close()

    if row:
        ensure_subnet_ips(row["id"], row["cidr"])
        await scan_vlan(row["id"])

    return RedirectResponse(url="/", status_code=303)


@app.post("/scan/{vlan_id}")
async def trigger_scan(request: Request, vlan_id: int):
    if not is_authenticated(request):
        return RedirectResponse(url="/login", status_code=303)

    await scan_vlan(vlan_id)
    referer = request.headers.get("referer", "")
    if f"/vlan/{vlan_id}" in referer:
        return RedirectResponse(url=f"/vlan/{vlan_id}", status_code=303)
    return RedirectResponse(url="/", status_code=303)


@app.post("/ips/{ip_id}/update")
async def update_ip(
    request: Request,
    ip_id: int,
    custom_hostname: str = Form(""),
    note: str = Form(""),
):
    if not is_authenticated(request):
        return RedirectResponse(url="/login", status_code=303)

    conn = get_connection()
    cur = conn.cursor()
    row = cur.execute("SELECT vlan_id, ip FROM ips WHERE id = ?", (ip_id,)).fetchone()
    cur.execute(
        "UPDATE ips SET custom_hostname = ?, note = ? WHERE id = ?",
        (custom_hostname.strip(), note.strip(), ip_id),
    )
    conn.commit()
    conn.close()

    if row:
        return RedirectResponse(
            url=f"/vlan/{row['vlan_id']}?focus_ip={row['ip']}", status_code=303
        )
    return RedirectResponse(url="/", status_code=303)


@app.post("/ips/{ip_id}/release")
async def release_ip(request: Request, ip_id: int):
    if not is_authenticated(request):
        return RedirectResponse(url="/login", status_code=303)

    conn = get_connection()
    cur = conn.cursor()
    row = cur.execute("SELECT vlan_id, ip FROM ips WHERE id = ?", (ip_id,)).fetchone()
    cur.execute(
        "UPDATE ips SET status = 'frei', fail_count = 0 WHERE id = ?",
        (ip_id,),
    )
    conn.commit()
    conn.close()

    if row:
        return RedirectResponse(
            url=f"/vlan/{row['vlan_id']}?focus_ip={row['ip']}", status_code=303
        )
    return RedirectResponse(url="/", status_code=303)


@app.get("/settings", response_class=HTMLResponse)
async def settings_page(request: Request, saved: int = 0):
    if not is_authenticated(request):
        return RedirectResponse(url="/login", status_code=303)

    conn = get_connection()
    row = conn.execute(
        "SELECT value FROM settings WHERE key = 'dns_servers'"
    ).fetchone()
    conn.close()

    return templates.TemplateResponse(
        "settings.html",
        {
            "request": request,
            "dns_servers": row["value"] if row else "",
            "saved": bool(saved),
            "auth_enabled": AUTH_ENABLED,
        },
    )


@app.post("/settings")
async def settings_save(
    request: Request,
    dns_servers: str = Form(""),
):
    if not is_authenticated(request):
        return RedirectResponse(url="/login", status_code=303)

    cleaned_lines = []
    for part in dns_servers.replace(",", "\n").splitlines():
        item = part.strip()
        if item and item not in cleaned_lines:
            cleaned_lines.append(item)
    cleaned_value = "\n".join(cleaned_lines)

    conn = get_connection()
    conn.execute(
        """
        INSERT INTO settings (key, value) VALUES ('dns_servers', ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value
        """,
        (cleaned_value,),
    )
    conn.commit()
    conn.close()

    return RedirectResponse(url="/settings?saved=1", status_code=303)
