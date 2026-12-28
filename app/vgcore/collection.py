"""Collection orchestration: fetch, merge, enrich, and persist the observed pool."""

import time

from . import state
from .fetch import fetch_nodes
from .pool_store import (
    _db,
    load_pool,
    manual_blocked,
    merge_pool,
    pool_count,
    save_pool,
)
from .probe import probe_sweep
from .purity import purity_sweep


def collect_once():
    """Fetch, enrich, and persist a pool snapshot."""
    with state._collect_lock:
        blocked_hosts, blocked_ips = manual_blocked()
        blacklist = set(state.BLACKLIST)
        nodes = [
            n
            for n in fetch_nodes(pool_size=pool_count())
            if (n.get("country") or "").upper() not in blacklist
            and n["host"] not in blocked_hosts
            and n.get("ip") not in blocked_ips
        ]
        pool = merge_pool(load_pool(), nodes)
        pool = {
            k: e
            for k, e in pool.items()
            if (e.get("country") or "").upper() not in blacklist
        }
        try:
            purity_sweep(pool)
        except Exception:
            pass
        try:
            probe_sweep(pool)
        except Exception:
            pass

        with state.pool_lock:
            current_blacklist = set(state.BLACKLIST)
            con = _db()
            try:
                # Re-read fields other threads may have updated during
                # the sweep (manual probe/favorite/block, dial counters)
                # so the snapshot save does not clobber them.
                marks = {
                    f"{r['host']}|{r['proto']}": dict(r)
                    for r in con.execute(
                        "SELECT host, proto, favorite, manual_block,"
                        " probe_ms, probe_at, dial_ok, dial_fail,"
                        " fail_count, last_fail_at FROM nodes"
                    )
                }
            finally:
                con.close()
            for key, cur in marks.items():
                if key in pool:
                    e = pool[key]
                    e["favorite"] = bool(cur["favorite"])
                    e["manual_block"] = bool(cur["manual_block"])
                    for f in ("dial_ok", "dial_fail", "fail_count"):
                        e[f] = max(e.get(f) or 0, cur[f] or 0)
                    if (cur["probe_at"] or 0) > (e.get("probe_at") or 0):
                        e["probe_ms"], e["probe_at"] = cur["probe_ms"], cur["probe_at"]
                    if (cur["last_fail_at"] or 0) > (e.get("last_fail_at") or 0):
                        e["last_fail_at"] = cur["last_fail_at"]
            pool = {
                k: e
                for k, e in pool.items()
                if (e.get("country") or "").upper() not in current_blacklist
            }
            save_pool(pool)
        return pool


def collector(before_collect=None, on_collect=None, interval=None):
    while True:
        try:
            if before_collect:
                before_collect()
            collect_once()
            if on_collect:
                on_collect()
        except Exception:
            pass
        # interval may be a callable so settings changes apply next round
        secs = interval() if callable(interval) else interval
        time.sleep(max(1, secs if secs is not None else state.COLLECT_INTERVAL))
