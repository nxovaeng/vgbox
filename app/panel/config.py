"""Panel paths, settings persistence, password hashing, sessions, and events."""

import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import sys
import threading
import time

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import vgcore as core  # noqa: E402

APP_DIR = Path(__file__).resolve().parent.parent
WORK = Path(os.environ.get("WORK_DIR", Path.home() / ".vpngate-prepare"))
TOKEN = os.environ.get("PREPARE_TOKEN", "")
SINGBOX = os.environ.get("SINGBOX_BIN", "sing-box")
LINES_FILE = WORK / "lines.json"
SETTINGS_FILE = WORK / "settings.json"
EVENTS_FILE = WORK / "events.jsonl"
SESSIONS_FILE = WORK / "sessions.json"
LAST_EXITS_FILE = WORK / "last_exits.json"
SESSION_TTL = 7 * 86400

_events_lock = threading.Lock()
_sessions_lock = threading.Lock()
sessions = {}


def log_event(line_name, msg):
    try:
        with _events_lock:
            WORK.mkdir(parents=True, exist_ok=True)
            with open(EVENTS_FILE, "a", encoding="utf-8") as f:
                f.write(
                    json.dumps(
                        {
                            "t": time.strftime("%Y-%m-%d %H:%M:%S"),
                            "line": line_name,
                            "msg": msg,
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )
    except OSError:
        pass


def atomic_write_json(path, data, mode=0o600):
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(target.suffix + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(target)
    if mode is not None:
        try:
            target.chmod(mode)
        except OSError:
            pass


def normalize_session_record(value):
    """Validate {created, csrf} session record."""
    if (
        isinstance(value, dict)
        and isinstance(value.get("created"), (int, float))
        and isinstance(value.get("csrf"), str)
        and value["csrf"]
    ):
        return {"created": float(value["created"]), "csrf": value["csrf"]}
    return None


def load_sessions():
    now = time.time()
    try:
        raw = json.loads(SESSIONS_FILE.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return {}
        loaded = {}
        for sid, value in raw.items():
            rec = normalize_session_record(value)
            if rec and now - rec["created"] < SESSION_TTL:
                loaded[str(sid)] = rec
        return loaded
    except Exception:
        return {}


def save_sessions():
    now = time.time()
    with _sessions_lock:
        pruned = {}
        for sid, value in list(sessions.items()):
            rec = normalize_session_record(value)
            if rec and now - rec["created"] < SESSION_TTL:
                pruned[sid] = rec
        sessions.clear()
        sessions.update(pruned)
        try:
            atomic_write_json(SESSIONS_FILE, pruned, mode=0o600)
        except OSError:
            pass


def hash_pw(pw):
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200000)
    return f"pbkdf2${salt}${dk.hex()}"


def check_pw(pw, stored):
    if not stored or not stored.startswith("pbkdf2$"):
        return False
    try:
        _, salt, digest = stored.split("$", 2)
        dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200000)
        return hmac.compare_digest(dk.hex(), digest)
    except ValueError:
        return False


def default_settings():
    return {
        "blacklist": [],
        "entry_username": "",
        "entry_password": "",
        "ipapi_is_key": "",
        "proxycheck_key": "",
        "abuseipdb_key": "",
        "scamalytics": {
            "user": "",
            "key": "",
            "host": "api12.scamalytics.com",
            "daily_limit": 150,
        },
        "panel_path": "",
        "panel_username": "admin",
        "min_purity": 60,
        "pool_per_page": 20,
        "collect_interval_min": 30,
        "extra_csv_urls": "",
        "fetch_proxy_url": "",
        "panel_password_hash": "",
        "api_token": "",
    }


def load_settings():
    st = default_settings()
    had_file = SETTINGS_FILE.exists()
    try:
        saved = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
        if isinstance(saved, dict):
            st.update(saved)
    except Exception:
        had_file = False
    if os.environ.get("PANEL_PATH"):
        st["panel_path"] = os.environ["PANEL_PATH"].strip("/")
    if not had_file and os.environ.get("PANEL_USER"):
        st["panel_username"] = os.environ["PANEL_USER"]
    if not had_file and os.environ.get("PANEL_PASSWORD"):
        st["panel_password_hash"] = hash_pw(os.environ["PANEL_PASSWORD"])
    if not had_file and os.environ.get("ENTRY_USER"):
        st["entry_username"] = os.environ["ENTRY_USER"]
    if not had_file and os.environ.get("ENTRY_PASSWORD"):
        st["entry_password"] = os.environ["ENTRY_PASSWORD"]
    if TOKEN:
        st["api_token"] = TOKEN
    return st


SETTINGS = load_settings()
PREFIX = "/" + SETTINGS["panel_path"] if SETTINGS["panel_path"] else ""


def apply_settings():
    core.state.BLACKLIST = {c.upper() for c in SETTINGS.get("blacklist") or []}
    core.state.SCAMALYTICS.update(SETTINGS.get("scamalytics") or {})
    core.state.IPAPI_IS_KEY = SETTINGS.get("ipapi_is_key") or ""
    core.state.PROXYCHECK_KEY = SETTINGS.get("proxycheck_key") or ""
    core.state.ABUSEIPDB_KEY = SETTINGS.get("abuseipdb_key") or ""
    core.state.EXTRA_CSV_URLS = [
        u.strip()
        for u in str(SETTINGS.get("extra_csv_urls") or "").split(",")
        if u.strip().startswith(("http://", "https://"))
    ]
    core.state.FETCH_PROXY_URL = SETTINGS.get("fetch_proxy_url") or ""


def save_settings():
    atomic_write_json(SETTINGS_FILE, SETTINGS, mode=0o600)
    apply_settings()


def mask_settings(settings_dict):
    """Return a template-safe copy with all secrets masked or stripped."""
    st = dict(settings_dict)
    for field in (
        "ipapi_is_key",
        "proxycheck_key",
        "abuseipdb_key",
        "entry_password",
        "fetch_proxy_url",
    ):
        st[field] = "***" if settings_dict.get(field) else ""
    sc = dict(settings_dict.get("scamalytics") or {})
    sc["key"] = "***" if sc.get("key") else ""
    st["scamalytics"] = sc
    st.pop("panel_password_hash", None)
    st.pop("api_token", None)
    return st


async def read_json_object(request):
    """Parse a JSON request body as a dict, returning None on invalid input."""
    try:
        data = await request.json()
    except Exception:
        return None
    return data if isinstance(data, dict) else None


apply_settings()
