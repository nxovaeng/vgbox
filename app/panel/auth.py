"""Authentication, CSRF protection, session lifecycle, and login rate limiting."""

import hmac
import secrets
import threading
import time

from fastapi.responses import JSONResponse, RedirectResponse

from . import config

_fails_lock = threading.Lock()
login_fails = {}
_RATE_WINDOW = 600
_MAX_FAILS = 10


def _bearer_ok(request):
    token = config.SETTINGS.get("api_token") or config.TOKEN
    if not token:
        return False
    header = request.headers.get("authorization") or ""
    return hmac.compare_digest(header, f"Bearer {token}")


def get_session(request):
    sid = request.cookies.get("session")
    if not sid:
        return None, None
    rec = config.normalize_session_record(config.sessions.get(sid))
    if not rec:
        return None, None
    if time.time() - rec["created"] >= config.SESSION_TTL:
        config.sessions.pop(sid, None)
        return None, None
    config.sessions[sid] = rec
    return sid, rec


def csrf_token_for(request):
    _, rec = get_session(request)
    return rec["csrf"] if rec else ""


def authed(request):
    if _bearer_ok(request):
        return True
    _, rec = get_session(request)
    return rec is not None


def check_csrf(request):
    """Enforce synchronizer CSRF token for cookie-authenticated mutations."""
    if _bearer_ok(request):
        return True
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return True
    _, rec = get_session(request)
    if not rec:
        return False
    presented = request.headers.get("x-csrf-token") or ""
    return bool(presented) and hmac.compare_digest(presented, rec["csrf"])


def guard(request):
    if not authed(request):
        if "/api/" in request.url.path:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        return RedirectResponse(f"{config.PREFIX}/login", status_code=302)
    if not check_csrf(request):
        return JSONResponse({"error": "invalid csrf token"}, status_code=403)
    return None


def is_https_request(request):
    if request.url.scheme == "https":
        return True
    return request.headers.get("x-forwarded-proto", "").lower() == "https"


def create_session():
    sid = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(24)
    config.sessions[sid] = {"created": time.time(), "csrf": csrf}
    config.save_sessions()
    return sid, csrf


def logout_session(request):
    sid = request.cookies.get("session")
    if sid and sid in config.sessions:
        config.sessions.pop(sid, None)
        config.save_sessions()


def _prune_login_fails(now):
    expired = [
        ip
        for ip, stamps in login_fails.items()
        if not stamps or now - max(stamps) >= _RATE_WINDOW
    ]
    for ip in expired:
        login_fails.pop(ip, None)


def login_rate_limited(ip):
    now = time.time()
    with _fails_lock:
        _prune_login_fails(now)
        fails = [t for t in login_fails.get(ip, []) if now - t < _RATE_WINDOW]
        if fails:
            login_fails[ip] = fails
        return len(fails) >= _MAX_FAILS


def record_login_fail(ip):
    now = time.time()
    with _fails_lock:
        _prune_login_fails(now)
        fails = [t for t in login_fails.get(ip, []) if now - t < _RATE_WINDOW]
        fails.append(now)
        login_fails[ip] = fails


def clear_login_fails(ip):
    with _fails_lock:
        login_fails.pop(ip, None)
