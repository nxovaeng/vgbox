"""Per-line purity profile schema, metadata, presets, and normalization."""

import copy

PURITY_SOURCES_META = [
    {"key": "ip-api", "label": "ip-api", "desc": "基础代理/机房/移动标记"},
    {"key": "scamalytics", "label": "Scamalytics", "desc": "欺诈分/外部黑名单"},
    {"key": "proxycheck", "label": "proxycheck", "desc": "风险分/VPN/代理/攻击历史"},
    {"key": "ipapi.is", "label": "ipapi.is", "desc": "机房/VPN/滥用/ISP 属性"},
    {"key": "abuseipdb", "label": "AbuseIPDB", "desc": "社区投诉置信度与分类"},
]

PURITY_FIELDS_META = [
    {"key": "fraud", "label": "欺诈分 (Scamalytics)", "kind": "signal", "default": 50},
    {"key": "risk", "label": "风险分 (proxycheck)", "kind": "signal", "default": 50},
    {"key": "datacenter", "label": "机房 / Hosting", "kind": "flag", "default": 35},
    {"key": "vpn", "label": "VPN 标记", "kind": "flag", "default": 20},
    {"key": "proxy", "label": "Proxy 标记", "kind": "flag", "default": 20},
    {"key": "tor", "label": "Tor 出口", "kind": "flag", "default": 70},
    {"key": "operator", "label": "已知 VPN/代理运营商", "kind": "flag", "default": 25},
    {"key": "blacklisted", "label": "外部黑名单", "kind": "flag", "default": 35},
    {"key": "abuse_confidence", "label": "投诉置信度 (AbuseIPDB)", "kind": "flag", "default": 30},
    {"key": "abuse_categories", "label": "近30天恶意投诉分类", "kind": "flag", "default": 10},
    {"key": "compromised", "label": "失陷主机", "kind": "flag", "default": 30},
    {"key": "abuser", "label": "滥用者标记", "kind": "flag", "default": 25},
    {"key": "scraper", "label": "爬虫/扫描标记", "kind": "flag", "default": 10},
    {"key": "attack_history", "label": "攻击历史", "kind": "flag", "default": 20},
    {"key": "mobile_bonus", "label": "移动网络加分", "kind": "bonus", "default": 3},
    {"key": "isp_bonus", "label": "ISP 属性加分", "kind": "bonus", "default": 3},
]

DEFAULT_PURITY_PROFILE = {
    "mode": "weighted",  # "weighted" (tunable smooth penalty) | "strict" (legacy hard caps)
    "sources": {s["key"]: {"enabled": True, "weight": 1.0} for s in PURITY_SOURCES_META},
    "fields": {f["key"]: {"enabled": True, "weight": f["default"]} for f in PURITY_FIELDS_META},
    "single_source_factor": 0.5,
    "consensus_min_sources": 2,
    "stale_abuse_decay": 0.5,
    "hard_caps": {
        "tor": 15,
        "datacenter_consensus": 30,
        "vpn_proxy_consensus": None,
        "operator": None,
    },
}

PURITY_PRESETS = {
    "balanced": copy.deepcopy(DEFAULT_PURITY_PROFILE),
    "relaxed": {
        **copy.deepcopy(DEFAULT_PURITY_PROFILE),
        "mode": "weighted",
        "single_source_factor": 0.3,
        "consensus_min_sources": 2,
        "stale_abuse_decay": 0.4,
        "fields": {
            **{f["key"]: {"enabled": True, "weight": f["default"]} for f in PURITY_FIELDS_META},
            "vpn": {"enabled": True, "weight": 10},
            "proxy": {"enabled": True, "weight": 10},
            "operator": {"enabled": False, "weight": 0},
        },
        "hard_caps": {
            "tor": 20,
            "datacenter_consensus": 45,
            "vpn_proxy_consensus": None,
            "operator": None,
        },
    },
    "strict": {
        **copy.deepcopy(DEFAULT_PURITY_PROFILE),
        "mode": "strict",
        "single_source_factor": 1.0,
        "consensus_min_sources": 2,
        "stale_abuse_decay": 0.5,
        "hard_caps": {
            "tor": 10,
            "datacenter_consensus": 20,
            "vpn_proxy_consensus": 35,
            "operator": 20,
        },
    },
}


def _clamp_float(value, default, low, high):
    try:
        num = float(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, num))


def _clamp_int(value, default, low, high):
    try:
        num = int(round(float(value)))
    except (TypeError, ValueError):
        return default
    return max(low, min(high, num))


def normalize_purity_profile(raw=None):
    """Validate and merge a line's purity profile against safe defaults."""
    profile = copy.deepcopy(DEFAULT_PURITY_PROFILE)
    if not isinstance(raw, dict):
        return profile
    if raw.get("mode") in ("weighted", "strict"):
        profile["mode"] = raw["mode"]

    raw_sources = raw.get("sources")
    if isinstance(raw_sources, dict):
        for meta in PURITY_SOURCES_META:
            key = meta["key"]
            item = raw_sources.get(key)
            if isinstance(item, dict):
                profile["sources"][key] = {
                    "enabled": bool(item.get("enabled", True)),
                    "weight": round(_clamp_float(item.get("weight"), 1.0, 0.0, 5.0), 2),
                }

    raw_fields = raw.get("fields")
    if isinstance(raw_fields, dict):
        for meta in PURITY_FIELDS_META:
            key = meta["key"]
            max_w = 30 if meta["kind"] == "bonus" else 100
            item = raw_fields.get(key)
            if isinstance(item, dict):
                profile["fields"][key] = {
                    "enabled": bool(item.get("enabled", True)),
                    "weight": _clamp_int(item.get("weight"), meta["default"], 0, max_w),
                }

    profile["single_source_factor"] = round(
        _clamp_float(raw.get("single_source_factor"), 0.5, 0.0, 1.0), 2
    )
    profile["consensus_min_sources"] = _clamp_int(
        raw.get("consensus_min_sources"), 2, 1, 5
    )
    profile["stale_abuse_decay"] = round(
        _clamp_float(raw.get("stale_abuse_decay"), 0.5, 0.0, 1.0), 2
    )

    raw_caps = raw.get("hard_caps")
    if isinstance(raw_caps, dict):
        for key in ("tor", "datacenter_consensus", "vpn_proxy_consensus", "operator"):
            if key in raw_caps:
                val = raw_caps[key]
                if val in (None, "", "none"):
                    profile["hard_caps"][key] = None
                else:
                    profile["hard_caps"][key] = _clamp_int(val, 30, 0, 100)
    return profile


def is_source_enabled(profile, source_name):
    cfg = normalize_purity_profile(profile)
    src = cfg["sources"].get(source_name)
    if not src:
        return True
    return bool(src["enabled"]) and src["weight"] > 0
