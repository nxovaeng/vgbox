"""Standalone single-instance sing-box lifecycle for `prepare.py serve`."""

import json
import os
import re
import subprocess
import threading
import time

from . import state
from .fetch import fetch_nodes
from .ovpn import clash, make_config_multi, switch_selector
from .pool_store import load_pool
from .purity import purity
from .ranking import rank

runtime_state = {"proc": None, "lease_until": 0, "current": None, "exits": []}
lock = threading.Lock()


def curl_proxy(url, timeout=15):
    t0 = time.time()
    r = subprocess.run(
        [
            "curl",
            "-s",
            "-w",
            "\n%{http_code}",
            "--max-time",
            str(timeout),
            "--proxy",
            f"socks5h://127.0.0.1:{state.PROXY_PORT}",
            "--",
            url,
        ],
        capture_output=True,
        text=True,
    )
    body, _, code = r.stdout.rpartition("\n")
    return r.returncode, round(time.time() - t0, 2), body.strip(), state.toint(code)


def _terminate_proc(proc):
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
            proc.wait(timeout=2)


def stop_current():
    _terminate_proc(runtime_state["proc"])
    runtime_state.update(proc=None, lease_until=0, current=None, exits=[])


def lease_watchdog():
    while True:
        time.sleep(10)
        with lock:
            if runtime_state["proc"] and time.time() > runtime_state["lease_until"]:
                stop_current()


def verify_exit(node, req):
    """Verify the currently selected tunnel exit through the local proxy."""
    rc, _, body, _ = curl_proxy("https://www.cloudflare.com/cdn-cgi/trace", 10)
    m = re.search(r"^ip=(\S+)", body, re.M)
    if rc != 0 or not m:
        return "trace failed"
    exit_ip = m.group(1)
    rc, _, body, _ = curl_proxy(
        "http://ip-api.com/json/?fields=status,query,countryCode,isp,as,proxy,hosting,mobile"
    )
    try:
        info = json.loads(body)
    except Exception:
        return "ip-api via proxy unparseable"
    score, deductions = purity(info)
    countries = [c.upper() for c in req.get("countries", [])]
    if countries and info.get("countryCode", "").upper() not in countries:
        return f"exit country {info.get('countryCode')} not in {countries}"
    if req.get("residential_only") and (info.get("proxy") or info.get("hosting")):
        return f"not residential (proxy={info.get('proxy')} hosting={info.get('hosting')})"
    if score < state.toint(req.get("min_purity", 0)):
        return f"purity {score} < {req.get('min_purity')}"
    if req.get("check_url"):
        if not str(req["check_url"]).startswith(("http://", "https://")):
            return "check_url must be http(s)"
        rc, _, _, code = curl_proxy(req["check_url"], 20)
        if rc != 0 or not (200 <= code < 400):
            return f"check_url rc={rc} http={code}"
    return {
        "exit_ip": exit_ip,
        "country": info.get("countryCode"),
        "isp": info.get("isp"),
        "as": info.get("as"),
        "proxy_flag": info.get("proxy"),
        "hosting": info.get("hosting"),
        "mobile": info.get("mobile"),
        "purity": score,
        "deductions": deductions,
    }


def try_candidates(nodes, req):
    """Connect candidate endpoints in one sing-box and verify via selector flips."""
    os.makedirs(state.WORK, exist_ok=True)
    cfg_path = os.path.join(state.WORK, "config.json")
    state.atomic_write_json(cfg_path, make_config_multi(nodes), mode=0o600, indent=2)
    chk = subprocess.run(
        [state.SINGBOX, "check", "-c", cfg_path], capture_output=True, text=True
    )
    if chk.returncode != 0:
        return None, [], [
            {"host": n["host"], "result": f"sing-box check: {chk.stderr.strip()[:200]}"}
            for n in nodes
        ]
    log_path = os.path.join(state.WORK, "singbox.log")
    with open(log_path, "w") as log:
        proc = subprocess.Popen(
            [state.SINGBOX, "run", "-c", cfg_path],
            stdout=log,
            stderr=subprocess.STDOUT,
        )
    deadline = time.time() + state.toint(req.get("connect_timeout", 25), 25)
    while time.time() < deadline:
        if proc.poll() is not None:
            proc.wait(timeout=1)
            return None, [], [
                {"host": n["host"], "result": "sing-box exited early"} for n in nodes
            ]
        try:
            clash("GET", "/version")
            break
        except Exception:
            time.sleep(0.5)
    pending = list(enumerate(nodes))
    ready = {}
    first_ready_at = None
    while pending and time.time() < deadline:
        if first_ready_at and time.time() > first_ready_at + 5:
            break
        for i, node in list(pending):
            switch_selector(f"ep{i}")
            rc, _, body, _ = curl_proxy(
                "https://www.cloudflare.com/cdn-cgi/trace", 3
            )
            if rc == 0 and re.search(r"^ip=", body, re.M):
                ready[i] = True
                first_ready_at = first_ready_at or time.time()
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
            attempts.append(att)
            continue
        switch_selector(f"ep{i}")
        verdict = verify_exit(node, req)
        if isinstance(verdict, str):
            att["result"] = verdict
        else:
            att["result"] = "ok"
            qualified.append((i, node, verdict))
        attempts.append(att)
    if not qualified:
        _terminate_proc(proc)
        return None, [], attempts
    switch_selector(f"ep{qualified[0][0]}")
    return proc, qualified, attempts


def do_prepare(req):
    with lock:
        if (
            runtime_state["proc"]
            and time.time() < runtime_state["lease_until"]
            and not req.get("force")
        ):
            return 409, {
                "ready": False,
                "error": "lease active",
                "current": runtime_state["current"],
                "lease_until": runtime_state["lease_until"],
            }
        stop_current()
        cand = rank(fetch_nodes(), req, load_pool())
        size = max(
            1,
            state.toint(
                req.get("warm_candidates", state.WARM_CANDIDATES),
                state.WARM_CANDIDATES,
            ),
        )
        proc, qualified, attempts = None, [], []
        for i in range(0, len(cand), size):
            proc, qualified, att = try_candidates(cand[i : i + size], req)
            attempts += att
            if proc:
                break
        if not proc:
            return 502, {
                "ready": False,
                "error": "no candidate passed",
                "attempts": attempts,
            }
        lease = state.toint(req.get("lease_seconds", 1800), 1800)
        exits = [
            {"ep": f"ep{i}", "host": node["host"], **verdict}
            for i, node, verdict in qualified
        ]
        runtime_state.update(
            proc=proc,
            lease_until=time.time() + lease,
            current=exits[0],
            exits=exits,
        )
        return 200, {
            "ready": True,
            "proxy": f"socks5h://127.0.0.1:{state.PROXY_PORT}",
            "http_proxy": f"http://127.0.0.1:{state.PROXY_PORT}",
            "current": exits[0],
            "warm_exits": exits[1:],
            "lease_until": runtime_state["lease_until"],
            "attempts": attempts,
        }


def do_switch(req):
    """Instant exit switch among warm qualified exits."""
    with lock:
        if not runtime_state["proc"] or time.time() > runtime_state["lease_until"]:
            return 409, {"ready": False, "error": "no active lease"}
        exits = runtime_state.get("exits") or []
        target = None
        if req.get("ep"):
            target = next((e for e in exits if e["ep"] == req["ep"]), None)
        elif req.get("host"):
            target = next((e for e in exits if e["host"] == req["host"]), None)
        elif exits and runtime_state.get("current"):
            ep_list = [e["ep"] for e in exits]
            cur_ep = runtime_state["current"].get("ep")
            if cur_ep in ep_list and len(exits) > 1:
                idx = ep_list.index(cur_ep)
                target = exits[(idx + 1) % len(exits)]
        if target is None:
            return 404, {"ready": False, "error": "no such warm exit", "exits": exits}
        t0 = time.time()
        switch_selector(target["ep"])
        runtime_state["current"] = target
        return 200, {
            "ready": True,
            "current": target,
            "switch_ms": round((time.time() - t0) * 1000),
            "warm_exits": [e for e in exits if e is not target],
        }
