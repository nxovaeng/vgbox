"""Login and logout routes."""

import hmac

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse

from ..panel import auth, config


def register(router: APIRouter, templates):
    @router.get("/login", response_class=HTMLResponse)
    def login_page(request: Request):
        return templates.TemplateResponse(
            request, "login.html", {"prefix": config.PREFIX, "csrf_token": ""}
        )

    @router.post("/login")
    async def login(request: Request):
        body = await config.read_json_object(request)
        if body is None:
            return JSONResponse({"error": "bad json"}, status_code=400)
        ip = request.client.host if request.client else "?"
        if auth.login_rate_limited(ip):
            return JSONResponse(
                {"error": "too many attempts, wait 10 min"}, status_code=429
            )
        username = str(body.get("username") or "")
        password = str(body.get("password") or "")
        user_ok = hmac.compare_digest(username, str(config.SETTINGS["panel_username"]))
        pw_ok = config.check_pw(password, config.SETTINGS["panel_password_hash"])
        if not user_ok or not pw_ok:
            auth.record_login_fail(ip)
            return JSONResponse({"error": "bad username/password"}, status_code=401)
        auth.clear_login_fails(ip)
        sid, _csrf = auth.create_session()
        resp = JSONResponse({"ok": True})
        # TODO(security): Dashboard is typically accessed via HTTP over SSH tunnel
        # (http://127.0.0.1:18080); Secure cookie is enabled dynamically on HTTPS.
        resp.set_cookie(
            "session",
            sid,
            httponly=True,
            samesite="lax",
            secure=auth.is_https_request(request),
            path=config.PREFIX or "/",
            max_age=config.SESSION_TTL,
        )
        return resp

    @router.post("/logout")
    def logout(request: Request):
        if (r := auth.guard(request)):
            return r
        auth.logout_session(request)
        resp = JSONResponse({"ok": True})
        resp.delete_cookie("session", path=config.PREFIX or "/")
        return resp
