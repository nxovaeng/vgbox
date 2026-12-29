"""External IP purity provider clients and batch pool sweep."""

import datetime
import json
import os
import threading
import time
import urllib.parse
import urllib.request

from . import state

_scamalytics_lock = threading.Lock()

# AbuseIPDB category IDs relevant to clean-exit screening.
ABUSE_BAD_CATEGORIES = {
    7: "phishing",
    15: "hacking",
    18: "brute-force",
    21: "web-app-attack",
    20: "exploited-host",
    19: "bad-web-bot",
    14: "port-scan",
}


def purity(info):
    """Transparent weighted score from ip-api fields."""
    score, deductions = 100, []
    if info.get("proxy"):
        score -= 40
        deductions.append("proxy:-40")
    if info.get("hosting"):
        score -= 40
        deductions.append("hosting:-40")
    if info.get("mobile"):
        score += 5
        deductions.append("mobile:+5")
    return max(0, min(100, score)), deductions


def _scamalytics_count_file():
    return os.path.join(state.WORK, "scamalytics_count.json")


def check_purity_scamalytics(ip):
    """v3 API: purity = 100 - fraud_score; daily local cap protects quota."""
    today = time.strftime("%Y-%m-%d")
    with _scamalytics_lock:
        cnt = state.read_json(_scamalytics_count_file(), {})
        if not isinstance(cnt, dict) or cnt.get("date") != today:
            cnt = {"date": today, "count": 0}
        if cnt["count"] >= int(state.SCAMALYTICS.get("daily_limit", 150)):
            raise RuntimeError("scamalytics daily limit")
        host = str(state.SCAMALYTICS.get("host") or "api12.scamalytics.com").strip()
        host = host.removeprefix("https://").removeprefix("http://").rstrip("/")
        if host == "api.scamalytics.com":
            host = "api12.scamalytics.com"
        base = host if host.endswith("/v3") else host + "/v3"
        user = urllib.parse.quote(str(state.SCAMALYTICS["user"]), safe="")
        query = urllib.parse.urlencode({"key": state.SCAMALYTICS["key"], "ip": ip})
        data = state.fetch_json(f"https://{base}/{user}?{query}", timeout=15)
        sc = data.get("scamalytics") or {}
        if sc.get("status") != "ok" or sc.get("scamalytics_score") is None:
            raise RuntimeError(f"scamalytics bad response: {sc.get('status')}")
        cnt["count"] += 1
        state.atomic_write_json(_scamalytics_count_file(), cnt)
    fraud = state.toint(sc.get("scamalytics_score"), 100)
    score = max(0, min(100, 100 - fraud))
    deductions = [f"scamalytics fraud {fraud} risk {sc.get('scamalytics_risk')}"]
    proxy = sc.get("scamalytics_proxy") or {}
    for flag, cap in (("is_datacenter", 40), ("is_vpn", 40)):
        if proxy.get(flag):
            score = min(score, cap)
            deductions.append(f"{flag} cap {cap}")
    if sc.get("is_blacklisted_external"):
        score = min(score, 40)
        deductions.append("blacklisted_external cap 40")
    credits = (sc.get("credits") or {}).get("remaining")
    if credits is not None:
        deductions.append(f"credits remaining {credits}")
    return score, deductions


def _fetch_proxycheck_raw(ip):
    quoted_ip = urllib.parse.quote(str(ip), safe="")
    url = f"https://proxycheck.io/v3/{quoted_ip}"
    if state.PROXYCHECK_KEY:
        url += "?" + urllib.parse.urlencode({"key": state.PROXYCHECK_KEY})
    data = state.fetch_json(url, timeout=15)
    if data.get("status") != "ok":
        raise RuntimeError(f"proxycheck {data.get('status')}: {data.get('message')}")
    return data.get(ip) or {}


def check_purity_proxycheck(ip):
    """proxycheck.io v3: detections.risk 0-100, operator attribution."""
    info = _fetch_proxycheck_raw(ip)
    det = info.get("detections") or {}
    risk = state.toint(det.get("risk"), 50)
    notes = [f"proxycheck risk {risk} conf {det.get('confidence')}"]
    if det.get("proxy"):
        notes.append("proxycheck proxy")
    if det.get("vpn"):
        notes.append("proxycheck vpn")
    op = (info.get("operator") or {}).get("name")
    if op:
        notes.append(f"operator {op}")
    return max(0, 100 - risk), notes


def _fetch_ipapi_is_raw(ip):
    if not state.IPAPI_IS_KEY:
        raise RuntimeError("ipapi.is key not configured")
    query = urllib.parse.urlencode({"q": ip})
    return state.fetch_json(
        f"https://api.ipapi.is/?{query}",
        timeout=15,
        headers={"Authorization": f"Bearer {state.IPAPI_IS_KEY}"},
    )



def ip_api_batch(ips):
    """Coarse ip-api flags for many IPs: {ip: info}, missing = unknown.

    One batch request per 100 IPs. A failed chunk yields no entries for
    its IPs (callers must treat unknown as pass, never as dirty), so an
    ip-api outage cannot empty the pool.
    """
    uniq = [ip for ip in dict.fromkeys(ips) if ip]
    out = {}
    for i in range(0, len(uniq), 100):
        chunk = uniq[i:i + 100]
        body = json.dumps(
            [{"query": ip, "fields": "query,proxy,hosting,mobile"}
             for ip in chunk]
        ).encode()
        req = urllib.request.Request(
            "http://ip-api.com/batch",
            data=body,
            headers={"Content-Type": "application/json",
                     "User-Agent": "Mozilla/5.0"},
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                infos = json.loads(resp.read())
        except Exception:
            continue
        for x in infos if isinstance(infos, list) else []:
            if isinstance(x, dict) and x.get("query"):
                out[x["query"]] = x
    return out


def apply_coarse_mark(e, info, now=None):
    """Stamp ip-api coarse flags onto a pool entry."""
    e["purity"], e["deductions"] = purity(info)
    e["purity_source"] = "ip-api"
    e["proxy_flag"] = info.get("proxy")
    e["hosting"] = info.get("hosting")
    e["mobile"] = info.get("mobile")
    e["purity_at"] = now or time.time()


def purity_sweep(pool, limit=None):
    """Coarse pool marking only: ip-api batch proxy/hosting/mobile flags.

    Quota-limited sources (Scamalytics/proxycheck/ipapi.is/AbuseIPDB) are
    reserved for real-exit verification in verify_exit; the pool sweep
    must never spend them. Node purity here is a coarse residential
    signal (100 clean / 60 one flag / 20 both), enough to screen known
    hosting/proxy nodes out of residential-only lines and to rank.
    """
    sweep_limit = state.PURITY_SWEEP_LIMIT if limit is None else limit
    now = time.time()
    countries = {c.upper() for c in state.POOL_COUNTRIES}
    cand = [
        e
        for e in pool.values()
        if (e.get("country") or "").upper() in countries
        and now - e["last_seen"] < 3600
        and (
            e.get("proxy_flag") is None
            or e.get("hosting") is None
            or e.get("purity_source") != "ip-api"
            or now - e.get("purity_at", 0) > 7 * 86400
        )
    ]
    cand.sort(
        key=lambda e: (
            0 if str(e.get("proto", "")).lower().startswith("udp") else 1,
            e.get("sessions", 999),
            e.get("ping", 999),
        )
    )
    cand = cand[:sweep_limit]
    if not cand:
        return 0
    by_ip = ip_api_batch([e["ip"] for e in cand])
    done = 0
    for e in cand:
        info = by_ip.get(e["ip"])
        if info:
            apply_coarse_mark(e, info, now)
            done += 1
    return done


def attrs_scamalytics(ip):
    score, notes = check_purity_scamalytics(ip)
    return {"source": "scamalytics", "fraud": 100 - score, "notes": notes}


def attrs_proxycheck(ip):
    info = _fetch_proxycheck_raw(ip)
    det = info.get("detections") or {}
    op = info.get("operator") or {}
    return {
        "source": "proxycheck",
        "risk": state.toint(det.get("risk"), 50),
        "confidence": det.get("confidence"),
        "proxy": bool(det.get("proxy")),
        "vpn": bool(det.get("vpn")),
        "tor": bool(det.get("tor")),
        "hosting": bool(det.get("hosting")),
        "scraper": bool(det.get("scraper")),
        "compromised": bool(det.get("compromised")),
        "anonymous": bool(det.get("anonymous")),
        "first_seen": det.get("first_seen"),
        "last_seen": det.get("last_seen"),
        "operator": op.get("name"),
        "operator_services": op.get("services") or [],
        "attack_history": info.get("attack_history") or {},
        "network_type": (info.get("network") or {}).get("type"),
    }


def attrs_ipapi_is(ip):
    d = _fetch_ipapi_is_raw(ip)
    company = d.get("company") or {}
    asn = d.get("asn") or {}
    return {
        "source": "ipapi.is",
        "datacenter": bool(d.get("is_datacenter")),
        "vpn": bool(d.get("is_vpn")),
        "proxy": bool(d.get("is_proxy")),
        "tor": bool(d.get("is_tor")),
        "abuser": bool(d.get("is_abuser")),
        "mobile": bool(d.get("is_mobile")),
        "crawler": bool(d.get("is_crawler")),
        "vpn_service": (d.get("vpn") or {}).get("service"),
        "company_type": company.get("type"),
        "company_abuser_score": company.get("abuser_score"),
        "asn_abuser_score": asn.get("abuser_score"),
    }


def attrs_abuseipdb(ip):
    """AbuseIPDB community complaint history for real-exit verification."""
    if not state.ABUSEIPDB_KEY:
        raise RuntimeError("abuseipdb key not configured")
    query = urllib.parse.urlencode(
        {"ipAddress": ip, "maxAgeInDays": 90, "verbose": ""}
    )
    data = state.fetch_json(
        f"https://api.abuseipdb.com/api/v2/check?{query}",
        timeout=15,
        headers={"Key": state.ABUSEIPDB_KEY, "Accept": "application/json"},
    )
    d = data.get("data") or {}
    now = datetime.datetime.now(datetime.timezone.utc)
    recent_cats, last_days = set(), None
    for r in (d.get("reports") or [])[:200]:
        try:
            at = datetime.datetime.fromisoformat(
                str(r.get("reportedAt")).replace("Z", "+00:00")
            )
            days = (now - at).days
        except Exception:
            continue
        if last_days is None or days < last_days:
            last_days = days
        if days <= 30:
            recent_cats.update(
                c for c in (r.get("categories") or []) if c in ABUSE_BAD_CATEGORIES
            )
    return {
        "source": "abuseipdb",
        "confidence": state.toint(d.get("abuseConfidenceScore"), 0),
        "total_reports": state.toint(d.get("totalReports"), 0),
        "distinct_users": state.toint(d.get("numDistinctUsers"), 0),
        "last_reported_at": d.get("lastReportedAt"),
        "last_report_days": last_days,
        "recent_bad_categories": sorted(
            ABUSE_BAD_CATEGORIES[c] for c in recent_cats
        ),
        "tor": bool(d.get("isTor")),
        "usage_type": d.get("usageType"),
    }


def attrs_ip_api(info):
    return {
        "source": "ip-api",
        "proxy": bool(info.get("proxy")),
        "hosting": bool(info.get("hosting")),
        "mobile": bool(info.get("mobile")),
    }
