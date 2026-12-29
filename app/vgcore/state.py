"""Shared configuration, mutable runtime state, and stdlib helpers."""

import datetime
import json
import os
import re
import threading
import urllib.request

SINGBOX = os.environ.get("SINGBOX_BIN", "sing-box")
WORK = os.environ.get("WORK_DIR", os.path.expanduser("~/.vgbox"))
TOKEN = os.environ.get("PREPARE_TOKEN", "")

VPNGATE_API = "https://www.vpngate.net/api/iphone/"
# raw main, not jsDelivr: jsDelivr serves s-maxage=43200 (12h CDN cache).
MIRROR_POOL_URL = (
    "https://raw.githubusercontent.com/GeorgeXie2333/"
    "vpngate-list-mirror/main/pool/servers.json"
)
MIRROR_CONFIG_URL = (
    "https://raw.githubusercontent.com/GeorgeXie2333/"
    "vpngate-list-mirror/main/pool/configs/{}.json"
)
MIRROR_DATA_URL = (
    "https://raw.githubusercontent.com/GeorgeXie2333/"
    "vpngate-list-mirror/main/data/vpngate.csv"
)

POOL_DB = os.environ.get("POOL_DB", os.path.join(WORK, "pool.db"))
COLLECT_INTERVAL = int(os.environ.get("COLLECT_INTERVAL", "900"))
POOL_COUNTRIES = [
    c.strip().upper()
    for c in os.environ.get("POOL_COUNTRIES", "JP,KR").split(",")
    if c.strip()
]
# Coarse ip-api batch marking only (one batch request per 100), so the
# sweep can cover more nodes without touching quota-limited sources.
PURITY_SWEEP_LIMIT = int(os.environ.get("PURITY_SWEEP_LIMIT", "100"))

BLACKLIST = set()
EXTRA_CSV_URLS = []
FETCH_PROXY_URL = ""
# Per-source collect interval in minutes, keyed by source label
# (direct / mirror-data / fetch-proxy / extra-source host). Sources
# absent here use the panel default (collect_interval_min, 30).
COLLECT_INTERVALS = {}
# Last collect attempt per source label (epoch seconds); the collector
# tick pulls only sources whose interval has elapsed. Manual refresh
# (collect_once with no filter) resets every label.
SOURCE_LAST_FETCH = {}
SCAMALYTICS = {
    "user": "",
    "key": "",
    "host": "api12.scamalytics.com",
    "daily_limit": 150,
}
PROXYCHECK_KEY = ""
IPAPI_IS_KEY = ""
ABUSEIPDB_KEY = ""

LAST_FETCH = {}
LAST_FETCH_LOCK = threading.Lock()
pool_lock = threading.RLock()
_collect_lock = threading.Lock()
_db_ready = False


def toint(x, d=0):
    try:
        return int(x)
    except Exception:
        return d


def normalize_collect_intervals(raw):
    """{source label: minutes 1..1440}; blank/invalid entries dropped
    so the source falls back to the panel default interval."""
    out = {}
    if isinstance(raw, dict):
        for label, minutes in raw.items():
            label = str(label or "").strip()[:128]
            if not label or minutes in (None, ""):
                continue
            try:
                minutes = int(round(float(minutes)))
            except (TypeError, ValueError):
                continue
            out[label] = max(1, min(1440, minutes))
    return out


def iso_age_h(ts):
    if not ts:
        return 9999
    try:
        dt = datetime.datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return (datetime.datetime.now(datetime.timezone.utc) - dt).total_seconds() / 3600
    except Exception:
        return 9999


def atomic_write_json(path, data, mode=None, indent=None):
    """Write JSON atomically via a temporary sibling file."""
    parent = os.path.dirname(path) or "."
    os.makedirs(parent, exist_ok=True)
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=indent)
    os.replace(tmp, path)
    if mode is not None:
        try:
            os.chmod(path, mode)
        except OSError:
            pass


def read_json(path, default=None):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def fetch_json(url, timeout=15, headers=None):
    req_headers = {"User-Agent": "Mozilla/5.0"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read())


def safe_filename_part(value, fallback="item", max_len=64):
    """Strip unsafe path characters from identifiers used in filenames."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", str(value or "")).strip("._-")
    return (cleaned or fallback)[:max_len]


def get_last_fetch():
    with LAST_FETCH_LOCK:
        return dict(LAST_FETCH)


def set_last_fetch(stats):
    with LAST_FETCH_LOCK:
        LAST_FETCH.clear()
        LAST_FETCH.update(stats)


def update_last_fetch(stats):
    """Merge collect-round counters into the last fetch stats."""
    with LAST_FETCH_LOCK:
        LAST_FETCH.update(stats)
