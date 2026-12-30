"""Background collector, health/kill-switch watchdog, and auto-start worker."""

import re
import threading
import time
import urllib.parse

from . import config, lines_config, runtime


def log_collect():
    """Write one event-log line summarizing per-source fetch results."""
    last_fetch = config.core.state.get_last_fetch()
    parts = []
    for src, st in last_fetch.items():
        if src.startswith("_") or not isinstance(st, dict):
            continue
        parts.append(
            f"{src} 失败({st.get('error')})"
            if st.get("error")
            else f"{src} {st.get('count')}个/{st.get('ms')}ms"
        )
    if parts:
        msg = " · ".join(parts) + f" · 合并 {last_fetch.get('_merged', '?')}"
        if "_new" in last_fetch:
            # Split counts: snapshot dirty nodes rejected at the gate
            # (never in pool, recount every round) vs flagged stock
            # actually deleted. Old last_fetch without split fields
            # falls back to the combined number.
            if "_coarse_rejected_new" in last_fetch:
                coarse = (
                    f"粗筛拒入 {last_fetch['_coarse_rejected_new']}"
                    f" · 删存量 {last_fetch.get('_coarse_deleted_old', 0)}"
                )
            else:
                coarse = f"粗筛剔除 {last_fetch.get('_coarse_rejected', 0)}"
            msg += (
                f" · 新增 {last_fetch['_new']}"
                f" · {coarse}"
                f" · 池子总数 {last_fetch.get('_pool_total', '?')}"
            )
        config.log_event("采集", msg)


def prepare_collection():
    countries = sorted({c for l in lines_config.load_lines() for c in l["whitelist"]})
    if countries:
        config.core.state.POOL_COUNTRIES = countries


def refresh_pool():
    prepare_collection()
    config.core.collect_once()
    log_collect()


def health():
    while True:
        time.sleep(30)
        for line in lines_config.load_lines():
            try:
                _health_line(line)
            except Exception:
                pass


def _health_line(line):
    with runtime.line_lock(line["id"]):
        with runtime.lock:
            rt = dict(runtime.runtime.get(line["id"]) or {})
        if (
            line.get("mode") != "auto"
            and rt.get("lease_until")
            and time.time() > rt["lease_until"]
            and rt.get("proc")
        ):
            config.log_event(line["name"], "租约到期，停止")
            runtime.stop_line(line["id"])
            return
        # Pinned manual lines restore after a failure/kill-switch, but not
        # after lease expiry or an explicit release (both leave no/ stopped
        # runtime); restart restore is handled by auto_start below.
        pinned_restore = bool(line.get("pinned_host")) and rt.get("status") in (
            "failed",
            "down",
            "killswitch",
        )
        if (
            line["enabled"]
            and (line.get("mode") == "auto" or pinned_restore)
            and rt.get("status") != "ready"
        ):
            delay = min(60 * 2 ** rt.get("retry_fails", 0), 900)
            if time.time() - rt.get("last_retry", 0) <= delay:
                return
            last = time.time()
            code, _ = runtime.prepare_line(line)
            with runtime.lock:
                rt2 = runtime.runtime.setdefault(line["id"], {})
                rt2["last_retry"] = last
                rt2["retry_fails"] = 0 if code == 200 else rt.get("retry_fails", 0) + 1
            return
        if rt.get("status") != "ready":
            return
        proc = rt.get("proc")
        if not proc or proc.poll() is not None:
            config.log_event(line["name"], "sing-box 进程已退出，状态 down")
            with runtime.lock:
                if line["id"] in runtime.runtime:
                    runtime.runtime[line["id"]]["status"] = "down"
            return
        rc, _, body, _ = runtime.curl_entry(
            line, "https://www.cloudflare.com/cdn-cgi/trace", 8
        )
        m = re.search(r"^ip=(\S+)", body, re.M)
        ok = rc == 0 and bool(m)
        if ok and m.group(1) != (rt.get("current") or {}).get("exit_ip"):
            try:
                quoted_ip = urllib.parse.quote(m.group(1), safe="")
                info = config.core.state.fetch_json(
                    f"http://ip-api.com/json/{quoted_ip}?fields=countryCode",
                    timeout=10,
                )
                cc = (info.get("countryCode") or "").upper()
                ok = cc in line["whitelist"] and cc not in (
                    config.SETTINGS.get("blacklist") or []
                )
            except Exception:
                ok = False
        if ok:
            # A passing check revalidates the current exit: clear the
            # consecutive-fail count (a lone 1/2 is usually a slow trace,
            # cf. JP flapping 1/2 then recovering) and any dead mark.
            current_ep = (rt.get("current") or {}).get("ep")
            with runtime.lock:
                if line["id"] in runtime.runtime:
                    rt2 = runtime.runtime[line["id"]]
                    rt2["fails"] = 0
                    if current_ep in (rt2.get("dead_eps") or []):
                        rt2["dead_eps"] = [
                            ep for ep in rt2["dead_eps"] if ep != current_ep
                        ]
            return
        fails = rt.get("fails", 0) + 1
        config.log_event(line["name"], f"健康巡检失败 {fails}/2")
        with runtime.lock:
            if line["id"] in runtime.runtime:
                runtime.runtime[line["id"]]["fails"] = fails
        if fails < 2:
            return
        # Mark this exit dead for the rest of the round. Excluding only
        # the current exit (the old logic) ping-ponged between two dead
        # warm exits forever: each flip reset fails=0 and status stayed
        # "ready", so the auto re-prepare branch above never fired.
        current = rt.get("current") or {}
        current_ep = current.get("ep")
        dead = set(rt.get("dead_eps") or [])
        if current_ep:
            dead.add(current_ep)
        if current.get("host"):
            try:
                config.core.record_dial_fail(
                    current["host"], current.get("proto")
                )
            except Exception:
                pass
        others = [e for e in (rt.get("exits") or []) if e["ep"] not in dead]
        if line["auto_switch"] and others:
            runtime.flip(line, others[0]["ep"])
            config.log_event(
                line["name"],
                f"自动切热备 {others[0]['host']} {others[0]['exit_ip']}",
            )
            with runtime.lock:
                if line["id"] in runtime.runtime:
                    runtime.runtime[line["id"]].update(
                        current=others[0], fails=0, dead_eps=sorted(dead)
                    )
        elif not others and line["enabled"] and (
            line.get("mode") == "auto" or line.get("pinned_host")
        ):
            # Every warm exit failed this round: block the entry and drop
            # to "failed" so the next health tick re-prepares through the
            # existing auto retry backoff (60s doubling, cap 15min)
            # instead of flipping between dead exits. prepare_line
            # revalidates candidates, so a dead exit only returns if it
            # passes verification again.
            runtime.flip(line, "block")
            config.log_event(line["name"], "热备全部失效，重新筛选")
            with runtime.lock:
                if line["id"] in runtime.runtime:
                    runtime.runtime[line["id"]].update(
                        status="failed", fails=0, dead_eps=sorted(dead)
                    )
        elif line["kill_switch"]:
            runtime.flip(line, "block")
            config.log_event(line["name"], "Kill-Switch 触发，入口已阻断")
            with runtime.lock:
                if line["id"] in runtime.runtime:
                    runtime.runtime[line["id"]].update(
                        status="killswitch", dead_eps=sorted(dead)
                    )
        else:
            with runtime.lock:
                if line["id"] in runtime.runtime:
                    runtime.runtime[line["id"]].update(
                        status="down", dead_eps=sorted(dead)
                    )


def start_background_workers():
    def interval_spec():
        # Per-source minutes; unlisted sources use the default.
        # Read fresh each tick so panel changes apply within a minute.
        return {
            "default_min": max(
                1, config.core.toint(config.SETTINGS.get("collect_interval_min"), 30)
            ),
            "intervals": config.SETTINGS.get("collect_intervals") or {},
        }
    threading.Thread(
        target=config.core.collection.collector,
        kwargs={
            "before_collect": prepare_collection,
            "on_collect": log_collect,
            "interval": interval_spec,
        },
        daemon=True,
    ).start()
    threading.Thread(target=health, daemon=True).start()

    def auto_start():
        time.sleep(3)
        for line in lines_config.load_lines():
            if line["enabled"] and (line.get("mode") == "auto" or line.get("pinned_host")):
                try:
                    runtime.prepare_line(line)
                except Exception:
                    pass

    threading.Thread(target=auto_start, daemon=True).start()
