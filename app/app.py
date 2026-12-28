#!/usr/bin/env python3
"""VPNGate clean-exit lines FastAPI entry point.

Supports both:
  - `uvicorn app:app --app-dir app` (used by deploy/vpngate-prepare.service)
  - `uvicorn app.app:app` (from repository root)
"""

from contextlib import asynccontextmanager
from pathlib import Path
import sys

APP_DIR = Path(__file__).resolve().parent
REPO_ROOT = APP_DIR.parent
for _p in (str(APP_DIR), str(REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from fastapi import APIRouter, FastAPI  # noqa: E402
from fastapi.responses import JSONResponse  # noqa: E402
from fastapi.templating import Jinja2Templates  # noqa: E402

from panel import config, lines_config, workers  # noqa: E402
from panel.routes import (  # noqa: E402
    auth as auth_routes,
    lines_api,
    pages,
    pool_api,
    settings_api,
)

templates = Jinja2Templates(directory=str(APP_DIR / "templates"))


@asynccontextmanager
async def lifespan(_app: FastAPI):
    config.WORK.mkdir(parents=True, exist_ok=True)
    config.sessions.update(config.load_sessions())
    if not config.LINES_FILE.exists():
        lines_config.save_lines(lines_config.default_lines())
    workers.start_background_workers()
    yield


app = FastAPI(title="vpngate-prepare", lifespan=lifespan)


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
    )
    response.headers.setdefault("Cache-Control", "no-store")
    # TODO(security): Templates still use inline scripts/styles; move to
    # external static files or per-request nonces before tightening script-src.
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; object-src 'none'",
    )
    return response


router = APIRouter(prefix=config.PREFIX)
auth_routes.register(router, templates)
pages.register(router, templates)
lines_api.register(router)
pool_api.register(router)
settings_api.register(router)
app.include_router(router)


@app.get("/")
def root():
    return JSONResponse({"error": "not found"}, status_code=404)
