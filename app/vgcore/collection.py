"""Collection orchestration: fetch, merge, enrich, and persist the observed pool."""

import ctypes
import gc
import time

from . import state
from .fetch import fetch_nodes
from .pool_store import (
    _db,
    apply_collect,
    load_pool_meta,
    manual_blocked,
    merge_pool,
    pool_count,
)
from .probe import probe_sweep
from .purity import purity_sweep
from .purity_providers import apply_coarse_mark, ip_api_batch


def _node_key(n):
    return f"{n['host']}|{str(n['ovpn']['proto']).lower()}"


def _coarse_dirty(info):
    return bool(info and (info.get("proxy") or info.get("hosting")))


# Fields purity_sweep/probe_sweep may mutate on pooled entries; diffed
# before/after so only touched rows are written back.
_SWEEP_FIELDS = (
    "purity", "purity_at", "purity_source", "proxy_flag", "hosting",
    "probe_ms", "probe_at", "deductions", "mobile",
)


def _release_memory():
    """Return freed arenas to the OS; RSS otherwise sticks at the peak
    of the largest transient (collect/prepare) on this 939MB box."""
    gc.collect()
    try:
        ctypes.CDLL("libc.so.6").malloc_trim(0)
    except Exception:
        pass


def collect_once():
    """Fetch, enrich, and persist a pool snapshot.

    ip-api coarse gate: a brand-new node flagged proxy/hosting never
    enters the pool, and a pooled node flagged by the sweep is deleted
    (favorite/manual_block marks exempt). Unknown (ip-api failure or
    no result) always passes: the coarse screen must not veto the
    unmeasured, or an ip-api outage would empty the pool.

    Memory: the pool is loaded light (no ovpn blobs) and written back
    incrementally -- snapshot rows full, sweep/probe touches partial,
    pruned rows deleted. The old load-all + save_pool rewrite
    materialized and re-serialized all ~3300 ovpn configs per round.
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
        existing = load_pool_meta()
        existing_keys = set(existing)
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
        snapshot_keys = {_node_key(n) for n in nodes}
        admitted_new = snapshot_keys - existing_keys
        pool = merge_pool(existing, nodes)
        del existing, nodes, new_nodes
        # Stamp the pre-screen result so the sweep need not redo it.
        now = time.time()
        for key in admitted_new:
            e = pool.get(key)
            info = marks.get(e.get("ip")) if e else None
            if e and info:
                apply_coarse_mark(e, info, now)
        del marks
        pool = {
            k: e
            for k, e in pool.items()
            if (e.get("country") or "").upper() not in blacklist
        }
        before = {
            k: tuple(e.get(f) for f in _SWEEP_FIELDS) for k, e in pool.items()
        }
        try:
            purity_sweep(pool)
        except Exception:
            pass
        try:
            probe_sweep(pool)
        except Exception:
            pass
        touched = {
            k
            for k, e in pool.items()
            if before.get(k) != tuple(e.get(f) for f in _SWEEP_FIELDS)
        }
        del before

        deleted_old = 0
        with state.pool_lock:
            current_blacklist = set(state.BLACKLIST)
            con = _db()
            try:
                # Re-read fields other threads may have updated during
                # the sweep (manual probe/favorite/block, dial counters)
                # so the snapshot save does not clobber them. Only rows
                # we are about to write or judge for coarse deletion.
                judge_keys = [
                    k for k, e in pool.items()
                    if e.get("proxy_flag") or e.get("hosting")
                ]
                want = snapshot_keys | touched | set(judge_keys)
                db_marks = {}
                want_list = sorted(want)
                for i in range(0, len(want_list), 400):
                    chunk = want_list[i:i + 400]
                    where = " OR ".join("(host=? AND proto=?)" for _ in chunk)
                    args = [
                        v
                        for k in chunk
                        for v in (k.rsplit("|", 1)[0], k.rsplit("|", 1)[1])
                    ]
                    for r in con.execute(
                        "SELECT host, proto, favorite, manual_block,"
                        " probe_ms, probe_at, dial_ok, dial_fail,"
                        f" fail_count, last_fail_at FROM nodes WHERE {where}",
                        args,
                    ):
                        db_marks[f"{r['host']}|{r['proto']}"] = dict(r)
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
            # Incremental write: snapshot rows carry fresh ovpn and are
            # upserted full; sweep/probe touches on other rows update
            # only the mutated fields; everything dropped above
            # (7-day prune, blacklist, coarse gate) is deleted.
            full = [pool[k] for k in snapshot_keys if k in pool]
            partial = [
                (
                    pool[k]["host"],
                    pool[k]["proto"],
                    {f: pool[k].get(f) for f in _SWEEP_FIELDS},
                )
                for k in touched
                if k in pool and k not in snapshot_keys
            ]
            delete_keys = [
                (k.rsplit("|", 1)[0], k.rsplit("|", 1)[1])
                for k in existing_keys - set(pool)
            ]
            apply_collect(full, partial, delete_keys)
        state.update_last_fetch({
            "_new": len(admitted_new & set(pool)),
            "_coarse_rejected": rejected_new + deleted_old,
            "_pool_total": len(pool),
        })
        _release_memory()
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
