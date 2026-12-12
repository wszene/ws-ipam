import asyncio
import os
from contextlib import asynccontextmanager
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from app.database import get_connection, init_db
from app.scanner import ensure_subnet_ips, scan_all_vlans, scan_vlan

SCAN_INTERVAL = int(os.getenv("SCAN_INTERVAL_SECONDS", "300"))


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
templates = Jinja2Templates(directory="app/templates")


@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request, vlan_id: int | None = None):
    conn = get_connection()
    vlans = conn.execute(
        "SELECT * FROM vlans ORDER BY COALESCE(vlan_id, 9999), name"
    ).fetchall()

    selected_vlan = None
    ips = []
    if vlans:
        if vlan_id is not None:
            selected_vlan = conn.execute(
                "SELECT * FROM vlans WHERE id = ?", (vlan_id,)
            ).fetchone()
        if not selected_vlan:
            selected_vlan = vlans[0]

        ips = (
            conn.execute(
                """
            SELECT * FROM ips
            WHERE vlan_id = ?
            ORDER BY INET_ATON(ip)
            """,
                (selected_vlan["id"],),
            ).fetchall()
            if False
            else conn.execute(
                "SELECT * FROM ips WHERE vlan_id = ?",
                (selected_vlan["id"],),
            ).fetchall()
        )
        ips = sorted(ips, key=lambda r: tuple(int(part) for part in r["ip"].split(".")))

    stats = {"frei": 0, "belegt": 0, "nicht_erreichbar": 0}
    for item in ips:
        if item["status"] in stats:
            stats[item["status"]] += 1

    conn.close()
    return templates.TemplateResponse(
        "index.html",
        {
            "request": request,
            "vlans": vlans,
            "selected_vlan": selected_vlan,
            "ips": ips,
            "stats": stats,
            "scan_interval": SCAN_INTERVAL,
        },
    )


@app.post("/vlans/add")
async def add_vlan(
    name: str = Form(...),
    vlan_tag: int | None = Form(None),
    cidr: str = Form(...),
):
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

    return RedirectResponse(
        url=f"/?vlan_id={row['id']}" if row else "/", status_code=303
    )


@app.post("/scan/{vlan_id}")
async def trigger_scan(vlan_id: int):
    await scan_vlan(vlan_id)
    return RedirectResponse(url=f"/?vlan_id={vlan_id}", status_code=303)


@app.post("/ips/{ip_id}/update")
async def update_ip(
    ip_id: int,
    custom_hostname: str = Form(""),
    note: str = Form(""),
):
    conn = get_connection()
    cur = conn.cursor()
    row = cur.execute("SELECT vlan_id FROM ips WHERE id = ?", (ip_id,)).fetchone()
    cur.execute(
        "UPDATE ips SET custom_hostname = ?, note = ? WHERE id = ?",
        (custom_hostname.strip(), note.strip(), ip_id),
    )
    conn.commit()
    conn.close()
    redirect_url = f"/?vlan_id={row['vlan_id']}" if row else "/"
    return RedirectResponse(url=redirect_url, status_code=303)


@app.post("/ips/{ip_id}/release")
async def release_ip(ip_id: int):
    conn = get_connection()
    cur = conn.cursor()
    row = cur.execute("SELECT vlan_id FROM ips WHERE id = ?", (ip_id,)).fetchone()
    cur.execute(
        "UPDATE ips SET status = 'frei', fail_count = 0 WHERE id = ?",
        (ip_id,),
    )
    conn.commit()
    conn.close()
    redirect_url = f"/?vlan_id={row['vlan_id']}" if row else "/"
    return RedirectResponse(url=redirect_url, status_code=303)
