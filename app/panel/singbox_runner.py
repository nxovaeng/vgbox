"""Per-line sing-box config generation, Clash API control, exit verification, and speedtest."""

import math
import re
import socket
import subprocess
import time
import urllib.parse

from . import config, lines_config


def terminate_proc(proc):
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
            proc.wait(timeout=2)


def make_line_config(line, nodes):
    user, pw = lines_config.entry_auth(line)
    endpoints, tags = [], []
    for i, node in enumerate(nodes):
        tag = f"ep{i}"
        endpoints.append(config.core.build_endpoint(node, tag=tag))
        tags.append(tag)
    # Default to block outbound until a candidate is verified.
    outbounds = [
        {
            "type": "selector",
            "tag": "exit",
            "outbounds": tags + ["block"],
            "default": "block",
            "interrupt_exist_connections": True,
        },
        {"type": "block", "tag": "block"},
    ]
    inbound = {
        "type": "mixed",
        "tag": "in",
        "listen": "127.0.0.1",
        "listen_port": line["entry_port"],
    }
    if user and pw:
        inbound["users"] = [{"username": user, "password": pw}]
    return {
        "log": {"level": "info", "timestamp": True},
        "dns": {
            "servers": [
                {
                    "type": "udp",
                    "tag": "dns-tunnel",
                    "server": "1.1.1.1",
                    "detour": "exit",
                }
            ],
            "final": "dns-tunnel",
            "strategy": "ipv4_only",
        },
        "inbounds": [inbound],
        "endpoints": endpoints,
        "outbounds": outbounds,
        "route": {"final": "exit"},  # kill-switch by construction
        "experimental": {
            "clash_api": {
                "external_controller": f"127.0.0.1:{lines_config.clash_port(line)}",
                "secret": config.TOKEN,
            }
        },
    }


def clash(line, method, path, obj=None):
    return config.core.clash(
        method,
        path,
        obj=obj,
        port=lines_config.clash_port(line),
        secret=config.TOKEN,
        timeout=5,
    )


def flip(line, tag):
    clash(line, "PUT", "/proxies/exit", {"name": tag})


def curl_entry(line, url, timeout=10):
    t0 = time.time()
    user, pw = lines_config.entry_auth(line)
    auth = (
        urllib.parse.quote(user, safe="")
        + ":"
        + urllib.parse.quote(pw, safe="")
        + "@"
        if user
        else ""
    )
    r = subprocess.run(
        [
            "curl",
            "-s",
            "-w",
            "\n%{http_code}",
            "--max-time",
            str(timeout),
            "--proxy",
            f"socks5h://{auth}127.0.0.1:{line['entry_port']}",
            "--",
            url,
        ],
        capture_output=True,
        text=True,
    )
    body, _, code = r.stdout.rpartition("\n")
    return r.returncode, round(time.time() - t0, 2), body.strip(), config.core.toint(code)


def verify_exit(line, node, pinned=False):
    rc, dt, body, _ = curl_entry(line, "https://www.cloudflare.com/cdn-cgi/trace")
    trace_ms = round(dt * 1000)
    m = re.search(r"^ip=(\S+)", body, re.M)
    if rc != 0 or not m:
        return "trace failed"
    exit_ip = m.group(1)
    try:
        quoted_ip = urllib.parse.quote(exit_ip, safe="")
        info = config.core.state.fetch_json(
            f"http://ip-api.com/json/{quoted_ip}"
            "?fields=status,query,countryCode,isp,as,proxy,hosting,mobile",
            timeout=15,
        )
    except Exception:
        return "ip-api direct query failed"
    if info.get("query") != exit_ip:
        return "ip-api query mismatch"
    profile = config.core.normalize_purity_profile(line.get("purity_profile"))
    attrs = []
    used_sources = []
    if config.core.is_source_enabled(profile, "ip-api"):
        attrs.append(config.core.attrs_ip_api(info))
        used_sources.append("ip-api")
    if (
        config.core.is_source_enabled(profile, "scamalytics")
        and config.core.state.SCAMALYTICS.get("user")
        and config.core.state.SCAMALYTICS.get("key")
    ):
        try:
            attrs.append(config.core.attrs_scamalytics(exit_ip))
            used_sources.append("scamalytics")
        except Exception:
            pass
    for name, fn in (
        ("proxycheck", config.core.attrs_proxycheck),
        ("ipapi.is", config.core.attrs_ipapi_is),
        ("abuseipdb", config.core.attrs_abuseipdb),
    ):
        if not config.core.is_source_enabled(profile, name):
            continue
        try:
            attrs.append(fn(exit_ip))
            used_sources.append(name)
        except Exception:
            pass
    score_detail = config.core.score_exit_detail(attrs, profile=profile)
    score = score_detail["score"]
    deductions = score_detail["notes"]
    purity_source = "+".join(used_sources) or "none"
    cc = (info.get("countryCode") or "").upper()
    if line["whitelist"] and cc not in line["whitelist"]:
        return f"exit country {cc} not in whitelist"
    if cc in (config.SETTINGS.get("blacklist") or []):
        return f"exit country {cc} blacklisted"
    min_p = lines_config.effective_min_purity(line)
    isp_reason = config.core.isp_mismatch(
        line.get("isp_include"), line.get("isp_exclude"),
        info.get("isp"), info.get("as"))
    if pinned:
        deductions = deductions + [
            f"pinned manual exit, purity {score} (line min {min_p}) not enforced"
        ]
        if isp_reason:
            deductions = deductions + [
                f"pinned manual exit, {isp_reason} not enforced"
            ]
    elif isp_reason:
        return isp_reason
    elif line["residential_only"] and (info.get("proxy") or info.get("hosting")):
        return f"not residential (proxy={info.get('proxy')} hosting={info.get('hosting')})"
    if not pinned and score < min_p:
        return f"purity {score} < {min_p}"
    if line["check_url"] and not pinned:
        if not line["check_url"].startswith(("http://", "https://")):
            return "check_url must be http(s)"
        rc, _, _, code = curl_entry(line, line["check_url"], 20)
        if rc != 0 or not (200 <= code < 400):
            return f"check_url rc={rc} http={code}"
    mbps = 0
    try:
        user, pw = lines_config.entry_auth(line)
        auth = (
            urllib.parse.quote(user, safe="")
            + ":"
            + urllib.parse.quote(pw, safe="")
            + "@"
        )
        r = subprocess.run(
            [
                "curl",
                "-s",
                "-o",
                "/dev/null",
                "-w",
                "%{speed_download}",
                "--max-time",
                "8",
                "--proxy",
                f"socks5h://{auth}127.0.0.1:{line['entry_port']}",
                "--",
                "https://speed.cloudflare.com/__down?bytes=1000000",
            ],
            capture_output=True,
            text=True,
        )
        mbps = round(float(r.stdout or 0) * 8 / 1e6, 2)
    except Exception:
        pass
    return {
        "exit_ip": exit_ip,
        "country": cc,
        "isp": info.get("isp"),
        "speed_mbps": mbps,
        "as": info.get("as"),
        "proxy_flag": info.get("proxy"),
        "hosting": info.get("hosting"),
        "mobile": info.get("mobile"),
        "purity": score,
        "deductions": deductions,
        "purity_mode": score_detail["mode"],
        "purity_breakdown": score_detail["breakdown"],
        "purity_used_sources": score_detail["used_sources"],
        "attrs": attrs,
        "purity_source": purity_source,
        "latency_ms": trace_ms,
        "sessions": node.get("sessions"),
        "proto": node["ovpn"]["proto"],
    }


def score_qualified(qualified):
    for e in qualified:
        speed = min(1.0, math.log1p(e.get("speed_mbps", 0)) / math.log1p(50))
        purity = (e.get("purity") or 0) / 100
        latency = 100 / (100 + (e.get("latency_ms") or 999))
        sessions_val = max(0.0, 1 - (e.get("sessions") or 150) / 150)
        age = min(1.0, (e.get("observed_age_h") or 0) / 72)
        proto = 1.0 if str(e.get("proto") or "").lower().startswith("udp") else 0.0
        e["score"] = round(
            20 * speed + 40 * purity + 15 * latency + 15 * sessions_val + 5 * age + 5 * proto,
            1,
        )
        e["score_detail"] = {
            "speed": round(20 * speed, 1),
            "purity": round(40 * purity, 1),
            "latency": round(15 * latency, 1),
            "sessions": round(15 * sessions_val, 1),
            "age": round(5 * age, 1),
            "proto": round(5 * proto, 1),
        }
    qualified.sort(key=lambda e: -e["score"])


def try_batch(line, nodes, sticky_host=None, pinned=False):
    config.WORK.mkdir(parents=True, exist_ok=True)
    safe_id = config.core.state.safe_filename_part(line["id"], fallback="line", max_len=32)
    cfg_path = config.WORK / f"config-{safe_id}.json"
    try:
        cfg = make_line_config(line, nodes)
    except Exception as e:
        return None, [], [
            {"host": n["host"], "result": f"config fetch failed: {e}"} for n in nodes
        ]
    config.atomic_write_json(cfg_path, cfg, mode=0o600)
    chk = subprocess.run(
        [config.SINGBOX, "check", "-c", str(cfg_path)],
        capture_output=True,
        text=True,
    )
    if chk.returncode != 0:
        return None, [], [
            {"host": n["host"], "result": f"sing-box check: {chk.stderr.strip()[:200]}"}
            for n in nodes
        ]
    log_path = config.WORK / f"singbox-{safe_id}.log"
    with open(log_path, "w", encoding="utf-8") as log:
        proc = subprocess.Popen(
            [config.SINGBOX, "run", "-c", str(cfg_path)],
            stdout=log,
            stderr=subprocess.STDOUT,
        )
    deadline = time.time() + 45
    while time.time() < deadline:
        if proc.poll() is not None:
            proc.wait(timeout=1)
            return None, [], [
                {"host": n["host"], "result": "sing-box exited early"} for n in nodes
            ]
        try:
            clash(line, "GET", "/version")
            break
        except Exception:
            time.sleep(0.5)
    pending, ready, first_ready = list(enumerate(nodes)), {}, None
    while pending and time.time() < deadline:
        if first_ready and time.time() > first_ready + 20:
            break
        for i, node in list(pending):
            flip(line, f"ep{i}")
            rc, _, body, _ = curl_entry(
                line, "https://www.cloudflare.com/cdn-cgi/trace", 3
            )
            if rc == 0 and re.search(r"^ip=", body, re.M):
                ready[i] = True
                first_ready = first_ready or time.time()
                pending.remove((i, node))
        if pending:
            time.sleep(1)
    qualified, attempts = [], []
    for i, node in enumerate(nodes):
        att = {
            "host": node["host"],
            "country": node["country"],
            "proto": node["ovpn"]["proto"],
            "sessions": node["sessions"],
            "pool_purity": node.get("pool_purity"),
            "observed_age_h": node.get("observed_age_h"),
            "ep": f"ep{i}",
        }
        if i not in ready:
            att["result"] = "endpoint not ready in time"
        else:
            flip(line, f"ep{i}")
            verdict = verify_exit(line, node, pinned=pinned)
            if isinstance(verdict, str):
                att["result"] = verdict
            else:
                att["result"] = "ok"
                qualified.append(
                    {
                        "ep": f"ep{i}",
                        "host": node["host"],
                        "observed_age_h": node.get("observed_age_h"),
                        **verdict,
                    }
                )
        attempts.append(att)
    if not qualified:
        terminate_proc(proc)
        return None, [], attempts
    score_qualified(qualified)
    if sticky_host:
        prev = next((e for e in qualified if e["host"] == sticky_host), None)
        if prev and prev["score"] >= qualified[0]["score"] - 10:
            qualified.remove(prev)
            qualified.insert(0, prev)
    qualified = qualified[: line["warm_candidates"]]
    flip(line, qualified[0]["ep"])
    return proc, qualified, attempts


def speedtest_node(host):
    """Connect a throwaway sing-box to one node and measure download speed."""
    nodes = {n["host"]: n for n in config.core.fetch_nodes(pool_size=config.core.pool_count())}
    node = nodes.get(host) or lines_config.pool_node(host)
    if not node:
        return 404, {"error": "节点不在当前列表且池中无配置，刷新池后再测"}
    if (node.get("country") or "").upper() in config.core.state.BLACKLIST:
        return 400, {"error": "blacklisted country"}
    probe_ms = config.core.probe_endpoint(node)
    config.core.update_node(
        host, node["ovpn"].get("proto"), probe_ms=probe_ms, probe_at=time.time()
    )
    if probe_ms is None:
        config.core.record_dial_fail(host, node["ovpn"].get("proto"))
        return 502, {"error": "测活失败：配置端口不通"}
    with socket.socket() as sk:
        sk.bind(("127.0.0.1", 0))
        port = sk.getsockname()[1]
    safe_host = config.core.state.safe_filename_part(host, fallback="node", max_len=64)
    cfg_path = config.WORK / f"speedtest-{safe_host}-{port}.json"
    config.atomic_write_json(cfg_path, config.core.make_config(node, port), mode=0o600)
    proc = subprocess.Popen(
        [config.SINGBOX, "run", "-c", str(cfg_path)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.time() + 45
        exit_ip = None
        while time.time() < deadline:
            r = subprocess.run(
                [
                    "curl",
                    "-s",
                    "--max-time",
                    "8",
                    "--proxy",
                    f"socks5h://127.0.0.1:{port}",
                    "https://www.cloudflare.com/cdn-cgi/trace",
                ],
                capture_output=True,
                text=True,
            )
            m = re.search(r"^ip=(\S+)", r.stdout, re.M)
            if m:
                exit_ip = m.group(1)
                break
            time.sleep(2)
        if not exit_ip:
            config.core.record_dial_fail(host, node["ovpn"].get("proto"))
            return 502, {"error": "tunnel not ready"}
        r = subprocess.run(
            [
                "curl",
                "-s",
                "-o",
                "/dev/null",
                "-w",
                "%{speed_download}",
                "--max-time",
                "20",
                "--proxy",
                f"socks5h://127.0.0.1:{port}",
                "https://speed.cloudflare.com/__down?bytes=2000000",
            ],
            capture_output=True,
            text=True,
        )
        mbps = round(float(r.stdout or 0) * 8 / 1e6, 2)
        return 200, {
            "ok": True,
            "host": host,
            "exit_ip": exit_ip,
            "mbps": mbps,
            "probe_ms": probe_ms,
        }
    finally:
        terminate_proc(proc)
        try:
            cfg_path.unlink(missing_ok=True)
        except OSError:
            pass
