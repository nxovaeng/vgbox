"""Per-line runtime state, locking, prepare/switch orchestration, and last-exit tracking."""

import json
import threading
import time

from . import config, lines_config
from .singbox_runner import (
    clash,
    curl_entry,
    flip,
    make_line_config,
    speedtest_node,
    terminate_proc,
    try_batch,
    verify_exit,
)

lock = threading.RLock()
_line_locks = {}
runtime = {}
preparing = set()


def line_lock(line_id):
    with lock:
        lk = _line_locks.get(line_id)
        if lk is None:
            lk = threading.RLock()
            _line_locks[line_id] = lk
        return lk


def _load_last_exits():
    try:
        data = json.loads(config.LAST_EXITS_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_last_exit(line_id, host):
    with lock:
        last = _load_last_exits()
        if host is None:
            last.pop(line_id, None)
        else:
            last[line_id] = host
        try:
            config.atomic_write_json(config.LAST_EXITS_FILE, last, mode=0o600)
        except OSError:
            pass


def stop_line(line_id):
    with lock:
        rt = runtime.pop(line_id, None)
    if rt:
        terminate_proc(rt.get("proc"))


def line_status(line):
    with lock:
        rt = dict(runtime.get(line["id"]) or {})
    proc = rt.get("proc")
    alive = bool(proc and proc.poll() is None)
    public = {
        **line,
        "entry_password": "",
        "entry_password_set": bool(line.get("entry_password")),
    }
    status = rt.get("status", "stopped")
    if not alive and status == "ready":
        status = "down"
    return {
        "line": public,
        "ready": alive and status == "ready",
        "status": status,
        "current": rt.get("current") if alive else None,
        "last_exit": None if alive else (rt.get("current") or rt.get("last_exit")),
        "exits": (rt.get("exits") or []) if alive else [],
        "attempts": rt.get("attempts") or [],
        "lease_until": rt.get("lease_until", 0),
        "started_at": rt.get("started_at", ""),
        "entry": f"socks5h://127.0.0.1:{line['entry_port']}",
    }


_prepare_global_lock = threading.Lock()


def prepare_line(line, pinned_node=None):
    with lock:
        if line["id"] in preparing:
            return 409, {"ready": False, "error": "already preparing"}
        preparing.add(line["id"])
    try:
        with _prepare_global_lock, line_lock(line["id"]):
            return _prepare_line(line, pinned_node=pinned_node)
    except Exception as e:
        with lock:
            runtime[line["id"]] = {
                "status": "failed",
                "attempts": [{"host": "-", "result": str(e)}],
            }
        return 502, {"ready": False, "error": str(e)}
    finally:
        with lock:
            preparing.discard(line["id"])


def _prepare_line(line, pinned_node=None):
    with lock:
        prev_rt = dict(runtime.get(line["id"]) or {})
    sticky = (prev_rt.get("current") or {}).get("host") or (
        prev_rt.get("last_exit") or {}
    ).get("host")
    if not sticky:
        sticky = _load_last_exits().get(line["id"])
    if pinned_node is None and line.get("pinned_host"):
        pinned_node = lines_config.pool_node(line["pinned_host"], line.get("pinned_proto") or None)
    if pinned_node is not None:
        sticky = pinned_node["host"]
        stop_line(line["id"])
        with lock:
            runtime[line["id"]] = {"status": "stopped", "last_exit": {"host": sticky}}
        proc, qualified, attempts = try_batch(line, [pinned_node], sticky, pinned=True)
        if not proc:
            config.core.record_dial_fail(sticky, pinned_node.get("ovpn", {}).get("proto"))
            config.log_event(line["name"], f"手动指定出口 {sticky} 连接/验证失败")
            with lock:
                runtime[line["id"]] = {"status": "failed", "attempts": attempts}
            return 502, {
                "ready": False,
                "pinned": sticky,
                "error": "pinned node failed",
                "attempts": attempts,
            }
        config.log_event(
            line["name"],
            f"手动指定出口 ready {qualified[0]['host']} {qualified[0]['exit_ip']} "
            f"纯净度 {qualified[0]['purity']}（不拦截）",
        )
        with lock:
            runtime[line["id"]] = {
                "proc": proc,
                "status": "ready",
                "exits": qualified,
                "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "current": qualified[0],
                "attempts": attempts,
                "fails": 0,
                "lease_until": time.time() + line["lease_seconds"],
            }
        return 200, {"ready": True, "pinned": sticky, **line_status(line)}

    all_nodes = config.core.fetch_nodes(pool_size=config.core.pool_count())
    cand = lines_config.rank_line(line, all_nodes, config.core.load_pool_meta())
    if sticky and not any(n["host"] == sticky for n in cand):
        prev_node = next((n for n in all_nodes if n["host"] == sticky), None)
        if prev_node:
            cand = [prev_node] + cand
    elif sticky:
        cand.sort(key=lambda n: n["host"] != sticky)

    with lock:
        taken = {
            e["host"]
            for lid, rt in runtime.items()
            if lid != line["id"]
            for e in (rt.get("exits") or [])
        }
        taken_ips = {
            e.get("exit_ip")
            for lid, rt in runtime.items()
            if lid != line["id"]
            for e in (rt.get("exits") or [])
        }
    cand = [n for n in cand if n["host"] not in taken and n.get("ip") not in taken_ips]
    cand = config.core.preprobe(cand)

    stop_line(line["id"])
    if sticky:
        with lock:
            runtime[line["id"]] = {"status": "stopped", "last_exit": {"host": sticky}}

    size = min(16, max(line["warm_candidates"] * 4, 12))
    proc, qualified, attempts = None, [], []
    for i in range(0, len(cand), size):
        proc, qualified, att = try_batch(line, cand[i : i + size], sticky)
        attempts += att
        if proc:
            break
    for att in attempts:
        if att["result"] == "endpoint not ready in time":
            config.core.record_dial_fail(att["host"], att.get("proto"))
        elif att["result"] == "ok":
            config.core.record_dial_ok(att["host"], att.get("proto"))
    if not proc:
        config.log_event(line["name"], f"筛选失败，{len(attempts)} 个候选无一合格")
        with lock:
            runtime[line["id"]] = {"status": "failed", "attempts": attempts}
        return 502, {"ready": False, "error": "no candidate passed", "attempts": attempts}

    _save_last_exit(line["id"], qualified[0]["host"])
    config.log_event(
        line["name"],
        f"ready 出口 {qualified[0]['host']} {qualified[0]['exit_ip']} "
        f"纯净度 {qualified[0]['purity']} 综合分 {qualified[0].get('score')}",
    )
    with lock:
        runtime[line["id"]] = {
            "proc": proc,
            "status": "ready",
            "exits": qualified,
            "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "current": qualified[0],
            "attempts": attempts,
            "fails": 0,
            "lease_until": time.time() + line["lease_seconds"],
        }
    return 200, {"ready": True, **line_status(line)}


def switch_line(line, req):
    with line_lock(line["id"]):
        with lock:
            rt = runtime.get(line["id"]) or {}
            exits = rt.get("exits") or []
            proc = rt.get("proc")
            current = rt.get("current")
        if not proc or proc.poll() is not None:
            return 409, {"ready": False, "error": "line not running"}
        if not exits:
            return 409, {"ready": False, "error": "no warm exits"}
        target = None
        if req.get("ep"):
            target = next((e for e in exits if e["ep"] == req["ep"]), None)
        elif req.get("host"):
            target = next((e for e in exits if e["host"] == req["host"]), None)
        elif len(exits) > 1 and current:
            ep_list = [e["ep"] for e in exits]
            if current.get("ep") in ep_list:
                idx = ep_list.index(current["ep"])
                target = exits[(idx + 1) % len(exits)]
        if target is None:
            return 404, {"ready": False, "error": "no such warm exit"}
        t0 = time.time()
        flip(line, target["ep"])
        config.log_event(line["name"], f"切换出口 {target['host']} {target['exit_ip']}")
        with lock:
            rt = runtime.get(line["id"])
            if rt is not None:
                rt.update(current=target, status="ready", fails=0)
                # Manual switch is the user revalidating this exit.
                if target["ep"] in (rt.get("dead_eps") or []):
                    rt["dead_eps"] = [
                        ep for ep in rt["dead_eps"] if ep != target["ep"]
                    ]
        return 200, {
            "ready": True,
            "current": target,
            "switch_ms": round((time.time() - t0) * 1000),
        }


__all__ = [
    "lock",
    "runtime",
    "preparing",
    "line_lock",
    "stop_line",
    "line_status",
    "prepare_line",
    "switch_line",
    "_save_last_exit",
    "make_line_config",
    "clash",
    "flip",
    "curl_entry",
    "verify_exit",
    "try_batch",
    "speedtest_node",
]
