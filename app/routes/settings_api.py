"""Base settings API endpoint."""

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from ..panel import auth, config, lines_config, runtime


def apply_settings_update(raw):
    """Validate and apply a settings payload; returns (status_code, response_dict)."""
    old_entry = (config.SETTINGS["entry_username"],
                 config.SETTINGS["entry_password"])
    old_blacklist = list(config.SETTINGS.get("blacklist") or [])
    new_user = config.SETTINGS["entry_username"]
    new_pw = config.SETTINGS["entry_password"]
    if "entry_username" in raw:
        new_user = str(raw.get("entry_username") or "")[:64]
        if not new_user:
            new_pw = ""
    if raw.get("entry_password") and raw["entry_password"] != "***":
        new_pw = str(raw["entry_password"])[:128]
    if bool(new_user) != bool(new_pw):
        return 400, {"error": "entry username/password must be set together"}

    if raw.get("panel_password"):
        pw_text = str(raw["panel_password"])
        if len(pw_text) < 8:
            return 400, {"error": "panel_password must be at least 8 characters"}

    config.SETTINGS["entry_username"] = new_user
    config.SETTINGS["entry_password"] = new_pw

    if "blacklist" in raw:
        config.SETTINGS["blacklist"] = lines_config.clean_codes(raw.get("blacklist"))
    for field in ("ipapi_is_key", "proxycheck_key", "abuseipdb_key"):
        val = raw.get(field)
        if val not in (None, "", "***"):
            config.SETTINGS[field] = "" if val == "-" else str(val)[:128]
    if "scamalytics" in raw and isinstance(raw.get("scamalytics"), dict):
        sc = raw["scamalytics"]
        sc_key = sc.get("key")
        if sc_key == "-":
            resolved_key = ""
        elif sc_key in (None, "", "***"):
            resolved_key = config.SETTINGS["scamalytics"].get("key", "")
        else:
            resolved_key = str(sc_key)[:128]
        config.SETTINGS["scamalytics"] = {
            "user": str(sc.get("user") or "")[:64],
            "key": resolved_key,
            "host": str(sc.get("host") or "api12.scamalytics.com")[:128],
            "daily_limit": max(
                1, min(100000, config.core.toint(sc.get("daily_limit"), 150))
            ),
        }
    if "min_purity" in raw:
        config.SETTINGS["min_purity"] = min(
            100, max(0, config.core.toint(raw["min_purity"], 60))
        )
    if "pool_per_page" in raw:
        config.SETTINGS["pool_per_page"] = min(
            200, max(5, config.core.toint(raw["pool_per_page"], 20))
        )
    if "extra_csv_urls" in raw:
        config.SETTINGS["extra_csv_urls"] = str(raw.get("extra_csv_urls") or "")[:2000]
    proxy_val = raw.get("fetch_proxy_url")
    if proxy_val not in (None, "", "***"):
        config.SETTINGS["fetch_proxy_url"] = (
            "" if proxy_val == "-" else str(proxy_val)[:500]
        )
    if "collect_interval_min" in raw:
        config.SETTINGS["collect_interval_min"] = min(
            1440, max(1, config.core.toint(raw["collect_interval_min"], 30))
        )
    if "collect_intervals" in raw:
        config.SETTINGS["collect_intervals"] = (
            config.core.state.normalize_collect_intervals(
                raw.get("collect_intervals")
            )
        )
    if raw.get("panel_username"):
        config.SETTINGS["panel_username"] = str(raw["panel_username"])[:64]
    if raw.get("panel_password"):
        config.SETTINGS["panel_password_hash"] = config.hash_pw(str(raw["panel_password"]))

    config.save_settings()
    if config.SETTINGS.get("blacklist") != old_blacklist:
        config.core.delete_countries(config.core.state.BLACKLIST)
        for line in lines_config.load_lines():
            with runtime.lock:
                cur = (runtime.runtime.get(line["id"]) or {}).get("current") or {}
            if (cur.get("country") or "").upper() in config.core.state.BLACKLIST:
                runtime.stop_line(line["id"])
    if (config.SETTINGS["entry_username"],
            config.SETTINGS["entry_password"]) != old_entry:
        for line in lines_config.load_lines():
            with runtime.lock:
                rt = runtime.runtime.get(line["id"]) or {}
                alive = bool(rt.get("proc") and rt["proc"].poll() is None)
            if alive and not line.get("entry_username"):
                runtime.stop_line(line["id"])
    if raw.get("panel_password"):
        config.sessions.clear()
        config.save_sessions()
    return 200, {"ok": True, "blacklist": config.SETTINGS["blacklist"]}


def register(router: APIRouter):
    @router.post("/api/settings")
    async def api_settings(request: Request):
        if (r := auth.guard(request)):
            return r
        raw = await config.read_json_object(request)
        if raw is None:
            return JSONResponse({"error": "bad json"}, status_code=400)
        code, obj = apply_settings_update(raw)
        return JSONResponse(obj, status_code=code)
