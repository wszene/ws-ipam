from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse
from starlette import status

from app.deps import (
    AUTH_COOKIE_NAME,
    AUTH_USER,
    SESSION_MAX_AGE_SECONDS,
    auth_is_active,
    get_app_subtitle,
    get_app_title,
    is_authenticated,
    make_auth_token,
    verify_login_credentials,
)

router = APIRouter()


@router.get("/login")
async def login_page(request: Request) -> Any:
    """Zeigt das Login-Formular an oder leitet bei gültiger Session auf / weiter."""
    if auth_is_active() and is_authenticated(request):
        return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={
            "app_title": get_app_title(),
            "app_subtitle": get_app_subtitle(),
            "error": "",
        },
    )


@router.post("/login")
async def login_submit(
    request: Request,
    username: str = Form(default=""),
    password: str = Form(default=""),
) -> Any:
    """Prüft die Zugangsdaten und setzt bei Erfolg das HttpOnly-Session-Cookie."""
    clean_user = username.strip()
    if not verify_login_credentials(clean_user, password):
        templates = request.app.state.templates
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
        make_auth_token(clean_user or AUTH_USER),
        max_age=SESSION_MAX_AGE_SECONDS,
        httponly=True,
        samesite="lax",
        path="/",
    )
    return response


@router.post("/logout")
async def logout(request: Request) -> RedirectResponse:
    """Löscht Session- und Auth-Cookies und leitet auf /login zurück."""
    try:
        if "session" in request.scope:
            request.session.clear()
    except Exception:
        pass
    response = RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    response.delete_cookie(AUTH_COOKIE_NAME, path="/", samesite="lax")
    response.delete_cookie("session", path="/", samesite="lax")
    return response
