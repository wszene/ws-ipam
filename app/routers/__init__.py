# Bündelt die FastAPI-Router für die Einbindung in app/main.py
from app.routers import auth, scans, settings, vlans

__all__ = ["auth", "scans", "settings", "vlans"]
