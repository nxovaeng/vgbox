"""Line configuration storage, validation, ranking, and host stats helpers."""

import json
import os
from pathlib import Path
import re
import shutil
import time
import uuid

from . import config

_LINE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


def default_lines():
    return [
        {
            "id": "jp",
            "name": "JP 线",
            "entry_port": 11080,
            "enabled": True,
            "whitelist": ["JP"],
            "residential_only": True,
            "min_purity": None,
            "max_sessions": 150,
            "protocols": ["udp", "tcp"],
            "warm_candidates": 3,
            "kill_switch": True,
            "auto_switch": True,
            "check_url": "",
            "lease_seconds": 3600,
            "mode": "manual",
            "min_health": 0,
            "require_probe_ok": False,
            "exclude_operators": "",
            "isp_include": "",
            "isp_exclude": "",
            "pinned_host": "",
            "pinned_proto": "",
            "entry_username": "",
            "entry_password": "",
            "purity_profile": config.core.normalize_purity_profile(),
        },
        {
            "id": "kr",
            "name": "KR 线",
            "entry_port": 11081,
            "enabled": True,
            "whitelist": ["KR"],
            "residential_only": True,
            "min_purity": None,
            "max_sessions": 150,
            "protocols": ["udp", "tcp"],
            "warm_candidates": 3,
            "kill_switch": True,
            "auto_switch": True,
            "check_url": "",
            "lease_seconds": 3600,
            "mode": "manual",
            "min_health": 0,
            "require_probe_ok": False,
            "exclude_operators": "",
            "isp_include": "",
            "isp_exclude": "",
            "pinned_host": "",
            "pinned_proto": "",
            "entry_username": "",
            "entry_password": "",
            "purity_profile": config.core.normalize_purity_profile(),
        },
    ]


def load_lines():
    try:
        data = json.loads(config.LINES_FILE.read_text(encoding="utf-8"))
        if isinstance(data, list):
            for ln in data:
                ln.pop("blacklist", None)
                ln.setdefault("mode", "manual")
                ln.setdefault("entry_username", "")
                ln.setdefault("entry_password", "")
                ln.setdefault("min_health", 0)
                ln.setdefault("require_probe_ok", False)
                ln.setdefault("exclude_operators", "")
                ln.setdefault("isp_include", "")
                ln.setdefault("isp_exclude", "")
                ln.setdefault("pinned_host", "")
                ln.setdefault("pinned_proto", "")
                ln["purity_profile"] = config.core.normalize_purity_profile(
                    ln.get("purity_profile")
                )
            return data
    except Exception:
        pass
    return default_lines()


def save_lines(lines):
    config.atomic_write_json(config.LINES_FILE, lines, mode=0o600)


def get_line(line_id):
    return next((l for l in load_lines() if l["id"] == line_id), None)


def set_pinned(line_id, host, proto=""):
    lines = load_lines()
    for ln in lines:
        if ln["id"] == line_id:
            ln["pinned_host"] = host or ""
            ln["pinned_proto"] = (str(proto or "").lower()[:16] if host else "")
    save_lines(lines)


def clash_port(line):
    return 19090 + (line["entry_port"] - 11080)


def clean_codes(v):
    if isinstance(v, str):
        v = re.split(r"[,\s]+", v)
    return sorted(
        {
            str(c).strip().upper()
            for c in (v or [])
            if re.fullmatch(r"[A-Za-z]{2}", str(c).strip())
        }
    )


def normalize_line(raw, existing=None):
    line = dict(existing or {})
    if existing:
        line_id = existing["id"]
    else:
        raw_id = str(raw.get("id") or "").strip()
        if raw_id and not _LINE_ID_RE.fullmatch(raw_id):
            raise ValueError("invalid line id (alphanumeric, _ or -, max 32 chars)")
        line_id = raw_id or uuid.uuid4().hex[:8]
    line["id"] = line_id
    line["name"] = str(raw.get("name") or "未命名线")[:40]
    line["entry_port"] = max(
        1024, min(65535, config.core.toint(raw.get("entry_port"), 11080))
    )
    line["enabled"] = bool(raw.get("enabled", True))
    line["whitelist"] = clean_codes(raw.get("whitelist"))
    if not line["whitelist"]:
        raise ValueError("whitelist required (strict: no fallback country)")
    line.pop("blacklist", None)
    line["residential_only"] = bool(raw.get("residential_only", True))
    mp = raw.get("min_purity")
    line["min_purity"] = (
        None
        if mp in (None, "")
        else max(0, min(100, config.core.toint(mp, 60)))
    )
    line["max_sessions"] = max(1, config.core.toint(raw.get("max_sessions"), 150))
    protos = [p for p in (raw.get("protocols") or ["udp", "tcp"]) if p in ("udp", "tcp")]
    line["protocols"] = protos or ["udp", "tcp"]
    line["warm_candidates"] = max(
        1, min(6, config.core.toint(raw.get("warm_candidates"), 3))
    )
    line["kill_switch"] = bool(raw.get("kill_switch", True))
    line["auto_switch"] = bool(raw.get("auto_switch", True))
    check_url = str(raw.get("check_url") or "").strip()[:300]
    if check_url and not check_url.startswith(("http://", "https://")):
        raise ValueError("check_url must start with http:// or https://")
    line["check_url"] = check_url
    line["lease_seconds"] = max(60, config.core.toint(raw.get("lease_seconds"), 3600))
    line["mode"] = raw.get("mode") if raw.get("mode") in ("auto", "manual") else "manual"
    line["min_health"] = max(0, min(100, config.core.toint(raw.get("min_health"), 0)))
    line["require_probe_ok"] = bool(raw.get("require_probe_ok", False))
    line["exclude_operators"] = str(raw.get("exclude_operators") or "")[:200]
    line["isp_include"] = str(raw.get("isp_include") or "").strip()[:200]
    line["isp_exclude"] = str(raw.get("isp_exclude") or "").strip()[:200]
    if "pinned_host" in raw:
        line["pinned_host"] = str(raw.get("pinned_host") or "")[:80]
        line["pinned_proto"] = str(raw.get("pinned_proto") or "").lower()[:16]
    else:
        line["pinned_host"] = str(line.get("pinned_host") or "")
        line["pinned_proto"] = str(line.get("pinned_proto") or "").lower()[:16]
    if not line["pinned_host"]:
        line["pinned_proto"] = ""
    line["entry_username"] = str(raw.get("entry_username") or "")[:64]
    if raw.get("entry_password"):
        line["entry_password"] = str(raw["entry_password"])[:128]
    elif not existing or not line["entry_username"]:
        line["entry_password"] = ""
    if bool(line["entry_username"]) != bool(line["entry_password"]):
        raise ValueError("entry override username/password must be set together")
    if "purity_profile" in raw:
        line["purity_profile"] = config.core.normalize_purity_profile(
            raw.get("purity_profile")
        )
    else:
        line["purity_profile"] = config.core.normalize_purity_profile(
            line.get("purity_profile")
        )
    return line


def entry_auth(line):
    """Return effective (user, password) or raise ValueError if missing/half-set."""
    if line.get("entry_username") or line.get("entry_password"):
        user = line.get("entry_username") or ""
        pw = line.get("entry_password") or ""
    else:
        user = config.SETTINGS.get("entry_username") or ""
        pw = config.SETTINGS.get("entry_password") or ""
    if bool(user) != bool(pw):
        raise ValueError("entry username/password must be set together")
    if not user:
        raise ValueError("entry username/password not set (base config or line)")
    return user, pw


def effective_min_purity(line):
    if line.get("min_purity") is not None:
        return line["min_purity"]
    return config.core.toint(config.SETTINGS.get("min_purity"), 60)


def rank_line(line, nodes, pool):
    wl = set(line["whitelist"])
    bl = set(config.SETTINGS.get("blacklist") or [])
    filtered = [
        n
        for n in nodes
        if (not wl or (n.get("country") or "").upper() in wl)
        and (n.get("country") or "").upper() not in bl
    ]
    req = {
        "countries": sorted(wl),
        "protocols": line["protocols"],
        "max_sessions": line["max_sessions"],
        "residential_only": line["residential_only"],
        "min_purity": effective_min_purity(line),
        "max_candidates": 48,
        "min_health": line.get("min_health", 0),
        "require_probe_ok": bool(line.get("require_probe_ok")),
        "exclude_operators": [
            x.strip()
            for x in str(line.get("exclude_operators") or "").split(",")
            if x.strip()
        ],
        "isp_include": config.core.isp_keywords(line.get("isp_include")),
        "isp_exclude": config.core.isp_keywords(line.get("isp_exclude")),
    }
    return config.core.rank(filtered, req, pool)


def pool_node(host, proto=None):
    e = config.core.get_node(host, proto)
    if not e or not e.get("ovpn"):
        return None
    return {
        "host": e["host"],
        "proto": e.get("proto") or e["ovpn"].get("proto") or "",
        "ip": e.get("ip"),
        "country": e["country"],
        "sessions": e.get("sessions") or 0,
        "ping": e.get("ping") or 999,
        "score": e.get("score") or 0,
        "operator": e.get("operator"),
        "ovpn": e["ovpn"],
    }


def shared_risk(sessions_count, purity_score):
    """Estimate only (labelled as such in UI): sessions + purity."""
    if sessions_count is None:
        return "unknown", "未知"
    if sessions_count <= 30 and (purity_score or 0) >= 90:
        return "low", "共享低"
    if sessions_count <= 100:
        return "mid", "共享中"
    return "high", "共享高"


def server_stats(line_status_fn):
    load = (
        os.getloadavg()
        if hasattr(os, "getloadavg")
        else (0.0, 0.0, 0.0)
    )
    mem = {}
    try:
        for ln in Path("/proc/meminfo").read_text().splitlines():
            k, v = ln.split(":", 1)
            mem[k] = int(v.split()[0]) // 1024
    except Exception:
        pass
    disk = shutil.disk_usage(str(config.WORK if config.WORK.exists() else "/"))
    uptime = 0.0
    try:
        uptime = float(Path("/proc/uptime").read_text().split()[0])
    except Exception:
        pass
    summary = config.core.pool_summary()
    # SQL aggregate; the old query_pool(per_page=2000) materialized
    # 2000 full rows (ovpn configs included) on every dashboard load.
    top = config.core.recent_country_counts(hours=1)
    lines = [line_status_fn(l) for l in load_lines()]
    ready = [l for l in lines if l["status"] == "ready" and l["current"]]
    db_path = Path(config.core.state.POOL_DB)
    return {
        "load": [round(x, 2) for x in load],
        "cpus": os.cpu_count(),
        "mem_used_mb": mem.get("MemTotal", 0) - mem.get("MemAvailable", 0),
        "mem_total_mb": mem.get("MemTotal", 0),
        "mem_avail_mb": mem.get("MemAvailable", 0),
        "disk_used_gb": round(disk.used / 1e9, 1),
        "disk_total_gb": round(disk.total / 1e9, 1),
        "disk_free_gb": round(disk.free / 1e9, 1),
        "uptime_days": int(uptime // 86400),
        "uptime_hours": int(uptime % 86400 // 3600),
        "online": len(ready),
        "lines_total": len(lines),
        "avg_purity": round(sum(l["current"]["purity"] for l in ready) / len(ready))
        if ready
        else 0,
        "pool_recent": summary["recent_1h"],
        "pool_size": summary["pool_size"],
        "pool_top": " · ".join(f"{c} {n}" for c, n in top),
        "pool_mtime": time.strftime(
            "%Y-%m-%d %H:%M:%S", time.localtime(db_path.stat().st_mtime)
        )
        if db_path.exists()
        else "-",
        # Real probe coverage (last 2h), not the recent-1h count
        # the old card duplicated.
        "probe_ok": summary.get("probe_2h_ok", 0),
        "probe_total": summary.get("probe_2h_total", 0),
        "probe_rate": round(
            100 * summary.get("probe_2h_ok", 0)
            / summary["probe_2h_total"])
        if summary.get("probe_2h_total")
        else 0,
        "probe_last": time.strftime(
            "%H:%M:%S", time.localtime(summary["probe_last_at"]))
        if summary.get("probe_last_at")
        else "-",
    }
