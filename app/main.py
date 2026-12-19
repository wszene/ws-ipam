from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app.database import init_db
from app.deps import get_active_default_dns, logger
from app.routers import auth, scans, settings, vlans
from app.scanner import scan_due_vlans

# Optionaler PVE-Sync für den Hintergrund-Loop
try:
    from app.pve import sync_all_pve_clusters  # type: ignore[import-not-found]
except ImportError:
    sync_all_pve_clusters = None  # type: ignore[assignment]

# Kurzer Tick, damit individuelle VLAN-Scan-Intervalle (z. B. VoIP alle 6h) sauber greifen
BACKGROUND_TICK_SECONDS = 60


async def _background_scanner_loop() -> None:
    """Prüft regelmäßig fällige VLAN-Scans und synchronisiert bei Bedarf PVE."""
    while True:
        await asyncio.sleep(BACKGROUND_TICK_SECONDS)
        try:
            await scan_due_vlans(default_dns_servers=get_active_default_dns())
        except Exception as exc:
            logger.exception("Hintergrund-Scan fehlgeschlagen: %s", exc)
        if callable(sync_all_pve_clusters):
            try:
                await asyncio.to_thread(sync_all_pve_clusters)
            except Exception as exc:
                logger.exception("PVE-Hintergrund-Sync fehlgeschlagen: %s", exc)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialisiert die Datenbank, startet den Scanner-Task und räumt beim Stopp auf."""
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


# FastAPI-Anwendung initialisieren, Templates bereitstellen und Router einhängen
app = FastAPI(title="ws-ipam", lifespan=lifespan)
app.state.templates = Jinja2Templates(directory="app/templates")
app.mount("/static", StaticFiles(directory="app/static"), name="static")

app.include_router(auth.router)
app.include_router(scans.router)
app.include_router(vlans.router)
app.include_router(settings.router)
