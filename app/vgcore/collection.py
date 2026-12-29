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
from .purity_providers import apply_coarse_mark, ip_api_batch


def _node_key(n):
    return f"{n['host']}|{str(n['ovpn']['proto']).lower()}"


def _coarse_dirty(info):
    return bool(info and (info.get("proxy") or info.get("hosting")))


def collect_once():
    """Fetch, enrich, and persist a pool snapshot.

    ip-api coarse gate: a brand-new node flagged proxy/hosting never
    enters the pool, and a pooled node flagged by the sweep is deleted
    (favorite/manual_block marks exempt). Unknown (ip-api failure or
    no result) always passes: the coarse screen must not veto the
    unmeasured, or an ip-api outage would empty the pool.
    """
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
        existing = load_pool()
        new_nodes = [n for n in nodes if _node_key(n) not in existing]
        # Pre-screen only the new arrivals (~20-30/round, one batch).
        marks = {}
        rejected_new = 0
        if new_nodes:
            try:
                marks = ip_api_batch([n.get("ip") for n in new_nodes])
            except Exception:
                marks = {}
            kept = []
            for n in nodes:
                info = marks.get(n.get("ip"))
                if _node_key(n) not in existing and _coarse_dirty(info):
                    rejected_new += 1
                    continue
                kept.append(n)
            nodes = kept
        admitted_new = {_node_key(n) for n in nodes} - set(existing)
        pool = merge_pool(existing, nodes)
        # Stamp the pre-screen result so the sweep need not redo it.
        now = time.time()
        for key in admitted_new:
            e = pool.get(key)
            info = marks.get(e.get("ip")) if e else None
            if e and info:
                apply_coarse_mark(e, info, now)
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

        deleted_old = 0
        with state.pool_lock:
            current_blacklist = set(state.BLACKLIST)
            con = _db()
            try:
                # Re-read fields other threads may have updated during
                # the sweep (manual probe/favorite/block, dial counters)
                # so the snapshot save does not clobber them.
                db_marks = {
                    f"{r['host']}|{r['proto']}": dict(r)
                    for r in con.execute(
                        "SELECT host, proto, favorite, manual_block,"
                        " probe_ms, probe_at, dial_ok, dial_fail,"
                        " fail_count, last_fail_at FROM nodes"
                    )
                }
            finally:
                con.close()
            for key, cur in db_marks.items():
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
            # Coarse-flagged pooled nodes are deleted, not just demoted;
            # favorite/manual_block marks persist (marked, still excluded
            # from candidates by their own rules).
            kept_pool = {}
            for k, e in pool.items():
                if (
                    (e.get("proxy_flag") or e.get("hosting"))
                    and not e.get("favorite")
                    and not e.get("manual_block")
                ):
                    if k in admitted_new:
                        rejected_new += 1
                    else:
                        deleted_old += 1
                    continue
                kept_pool[k] = e
            pool = kept_pool
            save_pool(pool)
        state.update_last_fetch({
            "_new": len(admitted_new & set(pool)),
            "_coarse_rejected": rejected_new + deleted_old,
            "_pool_total": len(pool),
        })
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
