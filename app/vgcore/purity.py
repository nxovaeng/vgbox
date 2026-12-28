"""Configurable attribute-level IP purity scoring engine."""

from .purity_profile import (
    DEFAULT_PURITY_PROFILE,
    PURITY_FIELDS_META,
    PURITY_PRESETS,
    PURITY_SOURCES_META,
    is_source_enabled,
    normalize_purity_profile,
)
from .purity_providers import (
    ABUSE_BAD_CATEGORIES,
    attrs_abuseipdb,
    attrs_ip_api,
    attrs_ipapi_is,
    attrs_proxycheck,
    attrs_scamalytics,
    check_purity_ipapi_is,
    check_purity_proxycheck,
    check_purity_scamalytics,
    purity,
    purity_sweep,
)


def _fraud_effective_pct(fraud):
    if fraud <= 5:
        return fraud * 0.4
    if fraud <= 25:
        return 2 + (fraud - 5) * 0.8
    return min(100, 18 + (fraud - 25) * 1.1)


def _score_exit_strict(attrs, cfg):
    """Legacy hard-cap scoring mode respecting per-source and per-field toggles."""
    notes, breakdown = [], []
    sources_cfg = cfg["sources"]
    fields_cfg = cfg["fields"]

    def sw(name):
        return sources_cfg.get(name, {}).get("weight", 1.0)

    def enabled(field_key):
        return fields_cfg[field_key]["enabled"] and fields_cfg[field_key]["weight"] > 0

    signals = []
    for a in attrs:
        src = a["source"]
        if src == "scamalytics" and enabled("fraud"):
            eff = round(_fraud_effective_pct(a["fraud"]))
            signals.append((eff, 0.5 * sw(src), "scamalytics fraud"))
            notes += a.get("notes") or []
        elif src == "proxycheck" and enabled("risk"):
            implied = max([
                100 if a.get("proxy") or a.get("compromised") else 0,
                75 if a.get("tor") or a.get("scraper") else 0,
                50 if a.get("vpn") else 0,
                33 if a.get("hosting") else 0,
            ])
            risk = max(0, a["risk"] - implied)
            if implied:
                notes.append(f"proxycheck risk {a['risk']} implied base {implied}")
            conf = a.get("confidence")
            if conf is not None and conf < 50:
                risk = round(risk * conf / 50)
                notes.append(f"proxycheck risk decayed by confidence {conf}")
            signals.append((risk, 0.5 * sw(src), "proxycheck risk"))
    if signals:
        wsum = sum(w for _, w, _ in signals)
        deduct_base = sum(v * w for v, w, _ in signals) / wsum
        score = 100 - deduct_base
        label = "base " + "+".join(f"{n} {v}" for v, _, n in signals)
        notes.append(label)
        breakdown.append({"field": "base_risk", "delta": -round(deduct_base, 1), "note": label})
    else:
        score = 100.0

    def cap(limit, why, field_key):
        nonlocal score
        if limit is not None and score > limit:
            delta = round(limit - score, 1)
            score = float(limit)
            notes.append(f"{why} cap {limit}")
            breakdown.append({"field": field_key, "delta": delta, "note": f"{why} cap {limit}"})

    def deduct(points, why, field_key):
        nonlocal score
        score -= points
        notes.append(f"{why} -{points}")
        breakdown.append({"field": field_key, "delta": -round(points, 1), "note": why})

    def count(flag, *names):
        return sum(1 for a in attrs if a["source"] in names and a.get(flag))

    if enabled("datacenter"):
        dc = count("datacenter", "ipapi.is") + count("hosting", "ip-api", "proxycheck")
        dc += sum(
            1 for a in attrs
            if a["source"] == "abuseipdb"
            and "data center" in (a.get("usage_type") or "").lower()
        )
        if dc >= cfg["consensus_min_sources"]:
            cap(cfg["hard_caps"]["datacenter_consensus"] if cfg["hard_caps"]["datacenter_consensus"] is not None else 20,
                f"datacenter/hosting x{dc}", "datacenter")
        elif dc >= 1:
            cap(45, f"datacenter/hosting x{dc}", "datacenter")

    if enabled("tor"):
        tor = count("tor", "ipapi.is", "proxycheck", "abuseipdb")
        if tor:
            cap(cfg["hard_caps"]["tor"] if cfg["hard_caps"]["tor"] is not None else 10,
                f"tor x{tor}", "tor")

    operators = list(dict.fromkeys(
        a.get("operator") or a.get("vpn_service")
        for a in attrs if a.get("operator") or a.get("vpn_service")
    )) if enabled("operator") else []
    vpn = count("vpn", "ipapi.is", "proxycheck") if enabled("vpn") else 0
    proxy = count("proxy", "ipapi.is", "proxycheck", "ip-api") if enabled("proxy") else 0
    if operators:
        cap(cfg["hard_caps"]["operator"] if cfg["hard_caps"]["operator"] is not None else 20,
            f"operator {','.join(operators)}", "operator")
    elif vpn >= cfg["consensus_min_sources"] or proxy >= cfg["consensus_min_sources"]:
        cap(cfg["hard_caps"]["vpn_proxy_consensus"] if cfg["hard_caps"]["vpn_proxy_consensus"] is not None else 35,
            f"vpn/proxy consensus vpn={vpn} proxy={proxy}", "vpn/proxy")
    elif vpn >= 1 or proxy >= 1:
        deduct(25, f"single-source vpn/proxy vpn={vpn} proxy={proxy}", "vpn/proxy")

    for a in attrs:
        if a["source"] == "scamalytics":
            for n in a.get("notes") or []:
                if "blacklisted" in n and enabled("blacklisted"):
                    cap(35, "blacklisted_external", "blacklisted")
                if ("is_datacenter cap" in n and enabled("datacenter")) or (
                    "is_vpn cap" in n and enabled("vpn")
                ):
                    cap(45, n.split(" cap")[0], "scamalytics_flag")
        if a["source"] == "abuseipdb":
            if enabled("abuse_confidence"):
                conf = a.get("confidence") or 0
                days = a.get("last_report_days")
                if conf and days is not None and days > 30:
                    conf = round(conf * cfg["stale_abuse_decay"])
                    notes.append(f"abuseipdb conf decayed, last report {days}d ago")
                if conf >= 75:
                    cap(35, f"abuseipdb confidence {conf}", "abuse_confidence")
                elif conf >= 50:
                    cap(50, f"abuseipdb confidence {conf}", "abuse_confidence")
                elif conf >= 25:
                    deduct(15, f"abuseipdb confidence {conf}", "abuse_confidence")
                elif conf >= 1:
                    deduct(5, f"abuseipdb confidence {conf}", "abuse_confidence")
            cats = a.get("recent_bad_categories") or []
            if cats and enabled("abuse_categories"):
                deduct(10, f"abuseipdb recent {','.join(cats)}", "abuse_categories")
        if a.get("compromised") and enabled("compromised"):
            cap(30, "compromised", "compromised")
        if a.get("abuser") and enabled("abuser"):
            cap(50, "abuser", "abuser")
        if (a.get("scraper") or a.get("crawler")) and enabled("scraper"):
            deduct(10, "scraper/crawler", "scraper")
        ah = a.get("attack_history") or {}
        attacks = sum(v for v in ah.values() if isinstance(v, (int, float)))
        if attacks and enabled("attack_history"):
            deduct(min(30, 5 + attacks), f"attack_history {ah}", "attack_history")
        if a.get("mobile") and enabled("mobile_bonus"):
            pts = fields_cfg["mobile_bonus"]["weight"]
            score += pts
            notes.append(f"mobile +{pts}")
            breakdown.append({"field": "mobile_bonus", "delta": pts, "note": a["source"]})
        if a.get("company_type") == "isp" and enabled("isp_bonus"):
            pts = fields_cfg["isp_bonus"]["weight"]
            score += pts
            notes.append(f"company isp +{pts}")
            breakdown.append({"field": "isp_bonus", "delta": pts, "note": a["source"]})
    return max(0, min(100, round(score))), notes, breakdown


def score_exit_detail(attrs_list, profile=None):
    """Score an exit from multi-source attributes using a tunable line profile."""
    cfg = normalize_purity_profile(profile)
    sources_cfg = cfg["sources"]
    fields_cfg = cfg["fields"]

    active_attrs = [
        a
        for a in (attrs_list or [])
        if sources_cfg.get(a.get("source"), {"enabled": True, "weight": 1.0})["enabled"]
        and sources_cfg.get(a.get("source"), {"enabled": True, "weight": 1.0})["weight"] > 0
    ]
    used_sources = list(dict.fromkeys(a["source"] for a in active_attrs))

    if cfg["mode"] == "strict":
        score, notes, breakdown = _score_exit_strict(active_attrs, cfg)
        return {
            "score": score,
            "notes": notes,
            "mode": "strict",
            "used_sources": used_sources,
            "breakdown": breakdown,
        }

    notes, breakdown = [], []
    score = 100.0
    consensus_n = cfg["consensus_min_sources"]
    single_factor = cfg["single_source_factor"]

    def sw(name):
        return sources_cfg.get(name, {}).get("weight", 1.0)

    def fcfg(key):
        return fields_cfg[key]

    def deduct(field_key, points, note):
        nonlocal score
        pts = round(max(0.0, points), 1)
        if pts <= 0:
            return
        score -= pts
        notes.append(f"{note} -{pts}")
        breakdown.append({"field": field_key, "delta": -pts, "note": note})

    def apply_cap(field_key, limit, note):
        nonlocal score
        if limit is not None and score > limit:
            delta = round(limit - score, 1)
            score = float(limit)
            notes.append(f"{note} cap {limit}")
            breakdown.append({"field": field_key, "delta": delta, "note": f"{note} cap {limit}"})

    # 1. Weighted base risk/fraud signals (averaged by source weight to avoid double counting).
    signals = []
    for a in active_attrs:
        src = a["source"]
        if src == "scamalytics" and fcfg("fraud")["enabled"] and fcfg("fraud")["weight"] > 0:
            eff = round(_fraud_effective_pct(a["fraud"]))
            contrib = eff * (fcfg("fraud")["weight"] / 100.0)
            signals.append((contrib, sw(src), f"fraud {a['fraud']}"))
            notes += a.get("notes") or []
        elif src == "proxycheck" and fcfg("risk")["enabled"] and fcfg("risk")["weight"] > 0:
            implied = max([
                100 if a.get("proxy") or a.get("compromised") else 0,
                75 if a.get("tor") or a.get("scraper") else 0,
                50 if a.get("vpn") else 0,
                33 if a.get("hosting") else 0,
            ])
            risk = max(0, a["risk"] - implied)
            if implied:
                notes.append(f"proxycheck risk {a['risk']} implied base {implied}")
            conf = a.get("confidence")
            if conf is not None and conf < 50:
                risk = round(risk * conf / 50)
                notes.append(f"proxycheck risk decayed by confidence {conf}")
            contrib = risk * (fcfg("risk")["weight"] / 100.0)
            signals.append((contrib, sw(src), f"risk {risk}"))
    if signals:
        wsum = sum(w for _, w, _ in signals)
        base_deduct = sum(c * w for c, w, _ in signals) / wsum
        deduct("base_risk", base_deduct, "base " + "+".join(label for _, _, label in signals))

    # 2. Consensus-aware flag penalties.
    def flag_hits(predicate):
        return [a["source"] for a in active_attrs if predicate(a)]

    def apply_flag(field_key, hits, label, cap_key=None):
        cfg_f = fcfg(field_key)
        if not hits or not cfg_f["enabled"] or cfg_f["weight"] <= 0:
            return
        unique_hits = list(dict.fromkeys(hits))
        is_consensus = len(unique_hits) >= consensus_n
        factor = 1.0 if is_consensus else single_factor
        avg_w = min(1.5, sum(sw(s) for s in unique_hits) / len(unique_hits))
        deduct(
            field_key,
            cfg_f["weight"] * factor * avg_w,
            f"{label} x{len(unique_hits)}({','.join(unique_hits)})",
        )
        if cap_key and is_consensus:
            apply_cap(field_key, cfg["hard_caps"].get(cap_key), f"{label} consensus")

    dc_hits = flag_hits(
        lambda a: (a["source"] == "ipapi.is" and a.get("datacenter"))
        or (a["source"] in ("ip-api", "proxycheck") and a.get("hosting"))
        or (a["source"] == "abuseipdb" and "data center" in (a.get("usage_type") or "").lower())
        or (
            a["source"] == "scamalytics"
            and any("is_datacenter cap" in n for n in (a.get("notes") or []))
        )
    )
    apply_flag("datacenter", dc_hits, "datacenter/hosting", cap_key="datacenter_consensus")

    tor_hits = flag_hits(
        lambda a: a["source"] in ("ipapi.is", "proxycheck", "abuseipdb") and a.get("tor")
    )
    if tor_hits and fcfg("tor")["enabled"] and fcfg("tor")["weight"] > 0:
        avg_w = min(1.5, sum(sw(s) for s in tor_hits) / len(tor_hits))
        deduct("tor", fcfg("tor")["weight"] * avg_w, f"tor x{len(tor_hits)}")
        apply_cap("tor", cfg["hard_caps"].get("tor"), f"tor x{len(tor_hits)}")

    operators = list(dict.fromkeys(
        a.get("operator") or a.get("vpn_service")
        for a in active_attrs if a.get("operator") or a.get("vpn_service")
    ))
    op_hits = flag_hits(lambda a: bool(a.get("operator") or a.get("vpn_service")))
    if operators and fcfg("operator")["enabled"] and fcfg("operator")["weight"] > 0:
        factor = 1.0 if len(set(op_hits)) >= consensus_n else single_factor
        avg_w = min(1.5, sum(sw(s) for s in op_hits) / len(op_hits))
        deduct("operator", fcfg("operator")["weight"] * factor * avg_w, f"operator {','.join(operators)}")
        apply_cap("operator", cfg["hard_caps"].get("operator"), f"operator {','.join(operators)}")

    vpn_hits = flag_hits(
        lambda a: (a["source"] in ("ipapi.is", "proxycheck") and a.get("vpn"))
        or (
            a["source"] == "scamalytics"
            and any("is_vpn cap" in n for n in (a.get("notes") or []))
        )
    )
    proxy_hits = flag_hits(
        lambda a: a["source"] in ("ipapi.is", "proxycheck", "ip-api") and a.get("proxy")
    )
    apply_flag("vpn", vpn_hits, "vpn")
    apply_flag("proxy", proxy_hits, "proxy")
    if len(set(vpn_hits)) >= consensus_n or len(set(proxy_hits)) >= consensus_n:
        apply_cap(
            "vpn/proxy",
            cfg["hard_caps"].get("vpn_proxy_consensus"),
            f"vpn/proxy consensus vpn={len(set(vpn_hits))} proxy={len(set(proxy_hits))}",
        )

    bl_hits = flag_hits(
        lambda a: a["source"] == "scamalytics"
        and any("blacklisted" in n for n in (a.get("notes") or []))
    )
    apply_flag("blacklisted", bl_hits, "blacklisted_external")

    comp_hits = flag_hits(lambda a: bool(a.get("compromised")))
    apply_flag("compromised", comp_hits, "compromised")

    abuser_hits = flag_hits(lambda a: bool(a.get("abuser")))
    apply_flag("abuser", abuser_hits, "abuser")

    scraper_hits = flag_hits(lambda a: bool(a.get("scraper") or a.get("crawler")))
    apply_flag("scraper", scraper_hits, "scraper/crawler")

    # 3. AbuseIPDB & attack history.
    for a in active_attrs:
        src = a["source"]
        w = min(1.5, sw(src))
        if src == "abuseipdb":
            if fcfg("abuse_confidence")["enabled"] and fcfg("abuse_confidence")["weight"] > 0:
                conf = a.get("confidence") or 0
                days = a.get("last_report_days")
                if conf and days is not None and days > 30:
                    conf = round(conf * cfg["stale_abuse_decay"])
                    notes.append(f"abuseipdb conf decayed, last report {days}d ago")
                if conf > 0:
                    deduct(
                        "abuse_confidence",
                        fcfg("abuse_confidence")["weight"] * (conf / 100.0) * w,
                        f"abuseipdb confidence {conf}",
                    )
            cats = a.get("recent_bad_categories") or []
            if cats and fcfg("abuse_categories")["enabled"] and fcfg("abuse_categories")["weight"] > 0:
                deduct(
                    "abuse_categories",
                    fcfg("abuse_categories")["weight"] * w,
                    f"abuseipdb recent {','.join(cats)}",
                )
        ah = a.get("attack_history") or {}
        attacks = sum(v for v in ah.values() if isinstance(v, (int, float)))
        if attacks and fcfg("attack_history")["enabled"] and fcfg("attack_history")["weight"] > 0:
            fw = fcfg("attack_history")["weight"]
            deduct(
                "attack_history",
                min(fw, (5 + attacks) * (fw / 30.0)) * w,
                f"attack_history {ah}",
            )
        if a.get("mobile") and fcfg("mobile_bonus")["enabled"] and fcfg("mobile_bonus")["weight"] > 0:
            pts = round(fcfg("mobile_bonus")["weight"] * w, 1)
            score += pts
            notes.append(f"mobile +{pts}")
            breakdown.append({"field": "mobile_bonus", "delta": pts, "note": src})
        if a.get("company_type") == "isp" and fcfg("isp_bonus")["enabled"] and fcfg("isp_bonus")["weight"] > 0:
            pts = round(fcfg("isp_bonus")["weight"] * w, 1)
            score += pts
            notes.append(f"company isp +{pts}")
            breakdown.append({"field": "isp_bonus", "delta": pts, "note": src})

    return {
        "score": max(0, min(100, round(score))),
        "notes": notes,
        "mode": "weighted",
        "used_sources": used_sources,
        "breakdown": breakdown,
    }


def score_exit(attrs_list, profile=None):
    """Weighted sub-attribute score 0-100 + deductions."""
    result = score_exit_detail(attrs_list, profile=profile)
    return result["score"], result["notes"]


__all__ = [
    "ABUSE_BAD_CATEGORIES",
    "PURITY_SOURCES_META",
    "PURITY_FIELDS_META",
    "DEFAULT_PURITY_PROFILE",
    "PURITY_PRESETS",
    "normalize_purity_profile",
    "is_source_enabled",
    "purity",
    "check_purity_scamalytics",
    "check_purity_proxycheck",
    "check_purity_ipapi_is",
    "purity_sweep",
    "attrs_scamalytics",
    "attrs_proxycheck",
    "attrs_ipapi_is",
    "attrs_abuseipdb",
    "attrs_ip_api",
    "score_exit",
    "score_exit_detail",
]
