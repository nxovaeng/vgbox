"""Multi-viewpoint VPNGate node fetching and CSV parsing."""

import base64
from concurrent.futures import ThreadPoolExecutor
import csv
import io
import os
import re
import socket
import subprocess
import time
import urllib.error
import urllib.parse

from . import state
from .ovpn import parse_ovpn

_CURL_RC = {
    5: "代理DNS",
    6: "DNS",
    7: "连不上",
    28: "超时",
    35: "TLS",
    52: "空回复",
    56: "接收中断",
    97: "代理握手",
}


def fetch_mirror_nodes():
    """Supplemental candidates from GeorgeXie2333/vpngate-list-mirror.

    Only nodes verified by its probe within the last 72h are kept; OpenVPN
    configs are content-addressed and fetched lazily.
    """
    cache = os.path.join(state.WORK, "mirror_pool.json")
    try:
        if time.time() - os.path.getmtime(cache) < 1800:
            cached = state.read_json(cache)
            if isinstance(cached, list):
                return cached
    except OSError:
        pass
    data = state.fetch_json(state.MIRROR_POOL_URL, timeout=60)
    nodes = []
    for sv in data.get("servers") or []:
        vp = sv.get("vpn_probe") or {}
        if vp.get("status") != "verified":
            continue
        if state.iso_age_h(vp.get("last_success_at") or vp.get("checked_at")) > 72:
            continue
        cc = (sv.get("country_code") or "").upper()
        if cc in state.BLACKLIST:
            continue
        targets = sv.get("probe_targets") or [{}]
        port = state.toint(targets[0].get("port"))
        if not port or not sv.get("ip"):
            continue
        nodes.append(
            {
                "host": sv.get("hostname") or sv["ip"],
                "ip": sv["ip"],
                "score": state.toint(sv.get("score")),
                "ping": state.toint(sv.get("ping_ms"), 999),
                "country": cc,
                "sessions": state.toint(sv.get("num_vpn_sessions"), 999),
                "mirror_config_sha": sv.get("openvpn_config_sha256"),
                "source": "mirror",
                "ovpn": {
                    "host": sv["ip"],
                    "port": port,
                    "proto": str(vp.get("protocol") or "udp").lower(),
                    "cipher": "AES-128-CBC",
                    "auth": "SHA1",
                    "ca": "",
                    "cert": "",
                    "key": "",
                },
            }
        )
    try:
        state.atomic_write_json(cache, nodes)
    except OSError:
        pass
    return nodes


def parse_csv(raw, source="direct"):
    nodes = []
    for r in csv.reader(io.StringIO(raw)):
        if len(r) < 15 or r[0].startswith(("#", "*")):
            continue
        try:
            o = parse_ovpn(base64.b64decode(r[14]).decode(errors="ignore"))
        except Exception:
            continue
        nodes.append(
            {
                "host": r[0],
                "ip": r[1],
                "score": state.toint(r[2]),
                "ping": state.toint(r[3], 999),
                "country": r[6],
                "sessions": state.toint(r[7], 999),
                "uptime_h": round(state.toint(r[8]) / 3600000, 1),
                "total_users": state.toint(r[9]),
                "speed_bps": state.toint(r[4]),
                "total_traffic": state.toint(r[10]),
                "log_type": r[11],
                "operator": r[12][:60],
                "source": source,
                "ovpn": o,
            }
        )
    return nodes


def _fetch_csv(url, proxy=""):
    import urllib.request

    if proxy:
        r = subprocess.run(
            ["curl", "-s", "--max-time", "40", "-x", proxy, "-A", "Mozilla/5.0", "--", url],
            capture_output=True,
            text=True,
        )
        if r.returncode != 0 or not r.stdout:
            raise RuntimeError(f"proxy fetch failed rc={r.returncode}")
        return r.stdout
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    # 30s socket timeout: sources fetch in parallel so a slow forwarder
    # (Vercel function cold start + upstream CSV fetch, observed up to
    # ~14s and occasional HTTP500) never blocks the others, but the
    # round still waits for it -- cap the wait instead of 60s.
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read().decode(errors="ignore")


def _fetch_error_label(exc):
    """Safe failure label without carrying URLs that may hold secret paths/creds."""
    if isinstance(exc, urllib.error.HTTPError):
        return f"HTTP{exc.code}"
    if isinstance(exc, urllib.error.URLError):
        reason = exc.reason
        if isinstance(reason, (TimeoutError, socket.timeout)):
            return "超时"
        return f"URLError({type(reason).__name__})"
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "超时"
    m = re.search(r"rc=(\d+)", str(exc))
    if m:
        rc = int(m.group(1))
        if rc == 0:
            return "空响应"
        return f"curl rc={rc}({_CURL_RC.get(rc, '未知')})"
    return type(exc).__name__


def _source_label(url):
    parsed = urllib.parse.urlparse(url)
    return parsed.netloc or url[:40]


def source_jobs():
    """Configured fetch sources as (url, label, proxy) in merge order.

    Labels are the per-source interval keys and the names in the
    collect log: direct / mirror-data / fetch-proxy fixed, extra
    forwarders by host (secret path never included)."""
    jobs = [
        (state.VPNGATE_API, "direct", ""),
        (state.MIRROR_DATA_URL, "mirror-data", ""),
    ]
    for u in state.EXTRA_CSV_URLS:
        if isinstance(u, str) and u.startswith(("http://", "https://")):
            jobs.append((u, _source_label(u), ""))
    if state.FETCH_PROXY_URL:
        jobs.append((state.VPNGATE_API, "fetch-proxy", state.FETCH_PROXY_URL))
    return jobs


def source_labels():
    return [label for _url, label, _proxy in source_jobs()]


def fetch_nodes(pool_size=None, only=None):
    """Multi-viewpoint fetch: direct + extra forwarders + https-proxy + mirror.

    only: optional set of source labels to pull this round (per-source
    collect intervals); None pulls every configured source."""
    nodes, seen = [], {}
    stats = {}

    def merge(batch):
        for n in batch:
            k = (n["host"], str(n["ovpn"]["proto"]).lower().split("-")[0])
            if k in seen:
                seen[k].setdefault("sources", [seen[k].get("source", "direct")])
                if n.get("source") not in seen[k]["sources"]:
                    seen[k]["sources"].append(n.get("source"))
            else:
                seen[k] = n
                nodes.append(n)

    jobs = source_jobs()
    if only is not None:
        jobs = [j for j in jobs if j[1] in only]

    def one(job):
        url, source, proxy = job
        t0 = time.time()
        try:
            batch = parse_csv(_fetch_csv(url, proxy), source)
            return source, batch, {
                "count": len(batch),
                "ms": round((time.time() - t0) * 1000),
                "error": None,
            }
        except Exception as exc:
            return source, [], {
                "count": 0,
                "ms": round((time.time() - t0) * 1000),
                "error": _fetch_error_label(exc),
            }

    with ThreadPoolExecutor(max_workers=max(1, len(jobs))) as ex:
        for source, batch, st in ex.map(one, jobs):  # order preserved: direct first
            stats[source] = st
            merge(batch)
            del batch  # raw CSV + dup configs freed before next source

    # Mirror rolling pool: initial import only (pool < 300, known size),
    # tied to the mirror-data schedule when pulling a subset.
    if pool_size is None or pool_size >= 300 or (
        only is not None and "mirror-data" not in only
    ):
        stats["_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
        stats["_merged"] = len(nodes)
        state.set_last_fetch(stats)
        return nodes

    t0 = time.time()
    try:
        batch = fetch_mirror_nodes()
        stats["mirror"] = {
            "count": len(batch),
            "ms": round((time.time() - t0) * 1000),
            "error": None,
        }
        merge(batch)
    except Exception as exc:
        stats["mirror"] = {
            "count": 0,
            "ms": round((time.time() - t0) * 1000),
            "error": _fetch_error_label(exc),
        }
    stats["_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
    stats["_merged"] = len(nodes)
    state.set_last_fetch(stats)
    return nodes
