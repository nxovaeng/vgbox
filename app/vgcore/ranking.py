"""Node health scoring, tier classification, and candidate ranking."""

import time

from . import state


def health_score(e, now=None):
    """0-100 from probe reachability + dial history with 6h failure decay."""
    now = time.time() if now is None else now
    score = 50.0
    if e.get("probe_ms") is not None and now - e.get("probe_at", 0) < 3600:
        score += 25
    elif e.get("probe_at") and now - e.get("probe_at", 0) < 3600:
        score -= 30  # probed recently, unreachable
    ok, bad = e.get("dial_ok", 0), e.get("dial_fail", 0)
    if ok + bad:
        score += 25 * (ok - bad) / (ok + bad)
    if now - e.get("last_fail_at", 0) < 6 * 3600:
        score -= 15
    return max(0, min(100, round(score)))


def isp_keywords(v):
    """Normalize an isp_include/isp_exclude value (comma string or list)
    to a lowercase keyword list."""
    if isinstance(v, str):
        v = v.split(",")
    return [str(x).strip().lower() for x in (v or []) if str(x).strip()]


def isp_mismatch(include, exclude, *texts):
    """Case-insensitive substring match of ISP/ASN keywords against texts
    (exit stage only: ip-api isp+as, so 'AS17676' matches the as field).
    Returns a reason string or None. Empty/unknown text passes.
    Never apply this to the pool operator at candidate stage: that field
    is the node owner's name ("XXX's owner"), not the ISP, so an include
    list would veto nearly every candidate before dialling."""
    text = " ".join(str(t) for t in texts if t).strip()
    if not text:
        return None
    low = text.lower()
    for kw in isp_keywords(exclude):
        if kw in low:
            return f"isp/as excluded by '{kw}' ({text})"
    inc = isp_keywords(include)
    if inc and not any(kw in low for kw in inc):
        return f"isp/as not in include list {inc} ({text})"
    return None


def tier_of(e, now=None):
    """hot: fresh + reachable + healthy; cold: stale or failing; else warm."""
    now = time.time() if now is None else now
    fresh = now - e["last_seen"] < 3600
    probed_ok = e.get("probe_ms") is not None and now - e.get("probe_at", 0) < 3600
    if fresh and probed_ok and health_score(e, now) >= 60:
        return "hot"
    if now - e["last_seen"] > 86400 or health_score(e, now) < 25:
        return "cold"
    return "warm"


def rank(nodes, req, pool, now=None):
    countries = [c.upper() for c in req.get("countries", [])]
    protocols = [p.lower() for p in req.get("protocols", ["udp", "tcp"])]
    max_sessions = state.toint(req.get("max_sessions", 999), 999)
    cand = [
        n
        for n in nodes
        if (not countries or (n.get("country") or "").upper() in countries)
        and str(n["ovpn"]["proto"]).lower().split("-")[0] in protocols
    ]
    now = time.time() if now is None else now
    kept = []
    excl_ops = [
        str(x).lower() for x in (req.get("exclude_operators") or []) if str(x).strip()
    ]
    min_health = state.toint(req.get("min_health"))
    blocked_hosts = {e["host"] for e in pool.values() if e.get("manual_block")}
    blocked_ips = {e.get("ip") for e in pool.values() if e.get("manual_block")}
    for n in cand:
        proto = str(n["ovpn"]["proto"]).lower()
        e = pool.get(f"{n['host']}|{proto}", {})
        if e.get("manual_block") or n["host"] in blocked_hosts \
                or n.get("ip") in blocked_ips:
            continue
        if req.get("residential_only") and (e.get("proxy_flag") or e.get("hosting")):
            continue
        if e.get("purity") is not None and e["purity"] < 20:
            continue
        if excl_ops:
            op = (n.get("operator") or e.get("operator") or "").lower()
            if any(x in op for x in excl_ops):
                continue
        # isp_include/isp_exclude judge at exit verification against the
        # real ip-api isp/as; candidate operator is the owner's name, not
        # the ISP, so it must not gate here (exclude_operators covers it).
        if req.get("require_probe_ok") and not (
            e.get("probe_ms") is not None and now - e.get("probe_at", 0) < 2 * 3600
        ):
            continue
        if min_health > 0 and health_score(e, now) < min_health:
            continue
        n["favorite"] = bool(e.get("favorite"))
        n["pool_purity"] = e.get("purity")
        n["observed_age_h"] = (
            round((now - e["first_seen"]) / 3600, 1) if e.get("first_seen") else 0
        )
        n["recent_fail"] = 1 if now - e.get("last_fail_at", 0) < 6 * 3600 else 0
        n["seen_ago_min"] = (
            round((now - e["last_seen"]) / 60, 1) if e.get("last_seen") else None
        )
        n["probe_dead"] = (
            1
            if (
                e.get("probe_at")
                and now - e["probe_at"] < 3600
                and e.get("probe_ms") is None
            )
            else 0
        )
        n["health"] = health_score(e, now) if e else 50
        kept.append(n)
    cand = kept

    def sess_bucket(n):
        fresh = n.get("seen_ago_min") is not None and n["seen_ago_min"] <= 35
        if 30 <= n["sessions"] <= max_sessions:
            return 0
        if n["sessions"] < 30 and fresh:
            return 1
        if 10 <= n["sessions"] < 30 or n["sessions"] > max_sessions:
            return 2
        return 3

    def score_bucket(n):
        return 0 if 200000 <= (n.get("score") or 0) <= 600000 else 1

    def fresh_bucket(n):
        a = n.get("seen_ago_min")
        if a is None:
            return 1
        return 0 if a <= 35 else 1 if a <= 120 else 2

    cand.sort(
        key=lambda n: (
            n["recent_fail"],
            n["probe_dead"],
            0 if n.get("favorite") else 1,
            sess_bucket(n),
            fresh_bucket(n),
            score_bucket(n),
            1 if n.get("mirror_config_sha") else 0,
            0 if str(n["ovpn"]["proto"]).lower().startswith("udp") else 1,
            -n["health"],
            -(n["pool_purity"] if n["pool_purity"] is not None else -1),
            -(n.get("score") or 0),
            -min(n.get("uptime_h") or 0, 720),
            -min(n["observed_age_h"], 72),
            1 if n["sessions"] == 0 else 0,
            n["sessions"],
            n["ping"],
        )
    )
    return cand[: state.toint(req.get("max_candidates", 12), 12)]
