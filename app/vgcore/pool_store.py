"""SQLite-backed observed node pool storage."""

import json
import os
import sqlite3
import time

from . import state

_POOL_COLS = [
    "host", "proto", "ip", "country", "sessions", "ping", "score",
    "uptime_h", "total_users", "speed_bps", "total_traffic",
    "log_type", "operator", "source", "first_seen", "last_seen",
    "seen_count", "sessions_min", "purity", "purity_at",
    "purity_source", "proxy_flag", "hosting", "probe_ms",
    "probe_at", "last_fail_at", "fail_count", "dial_ok",
    "dial_fail", "favorite", "manual_block",
]


def _db():
    os.makedirs(os.path.dirname(state.POOL_DB) or ".", exist_ok=True)
    con = sqlite3.connect(state.POOL_DB, timeout=30)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA busy_timeout=30000")
    if not state._db_ready:
        with state.pool_lock:
            if not state._db_ready:
                con.execute(
                    "CREATE TABLE IF NOT EXISTS nodes ("
                    "host TEXT, proto TEXT, ip TEXT, country TEXT,"
                    "sessions INTEGER, ping INTEGER, score INTEGER,"
                    "uptime_h REAL, total_users INTEGER, speed_bps INTEGER,"
                    "total_traffic INTEGER, log_type TEXT, operator TEXT,"
                    "source TEXT, first_seen REAL, last_seen REAL,"
                    "seen_count INTEGER, sessions_min INTEGER,"
                    "purity INTEGER, purity_at REAL, purity_source TEXT,"
                    "proxy_flag INTEGER, hosting INTEGER, probe_ms INTEGER,"
                    "probe_at REAL, last_fail_at REAL, fail_count INTEGER,"
                    "dial_ok INTEGER, dial_fail INTEGER,"
                    "favorite INTEGER DEFAULT 0,"
                    "manual_block INTEGER DEFAULT 0,"
                    "sources TEXT, ovpn TEXT, extra TEXT,"
                    "PRIMARY KEY (host, proto))"
                )
                for idx in (
                    "country",
                    "last_seen",
                    "purity",
                    "operator",
                    "favorite",
                    "manual_block",
                ):
                    con.execute(
                        f"CREATE INDEX IF NOT EXISTS idx_nodes_{idx} ON nodes({idx})"
                    )
                con.commit()
                try:
                    os.chmod(state.POOL_DB, 0o600)
                except OSError:
                    pass
                state._db_ready = True
    return con


def _entry_to_row(e):
    extra = {
        k: v
        for k, v in e.items()
        if k not in _POOL_COLS and k not in ("sources", "ovpn")
    }
    row = {c: e.get(c) for c in _POOL_COLS}
    row["favorite"] = 1 if e.get("favorite") else 0
    row["manual_block"] = 1 if e.get("manual_block") else 0
    for c in ("proxy_flag", "hosting"):
        row[c] = None if e.get(c) is None else (1 if e.get(c) else 0)
    row["sources"] = json.dumps(e.get("sources")) if e.get("sources") else None
    row["ovpn"] = json.dumps(e["ovpn"]) if e.get("ovpn") else None
    row["extra"] = json.dumps(extra) if extra else None
    return row


def _row_to_entry(r):
    keys = set(r.keys())
    e = {c: r[c] for c in _POOL_COLS if c in keys}
    for c in ("proxy_flag", "hosting", "favorite", "manual_block"):
        if e.get(c) is not None:
            e[c] = bool(e[c])
    # ovpn (ca/cert/key, several KB per node) and sources are only
    # present on full selects; light selects omit them entirely so a
    # 3300-node pool scan does not materialize every config.
    e["sources"] = json.loads(r["sources"]) if "sources" in keys and r["sources"] else None
    e["ovpn"] = json.loads(r["ovpn"]) if "ovpn" in keys and r["ovpn"] else None
    if "has_config" in keys:
        e["has_config"] = bool(r["has_config"])
    if "ovpn_port" in keys:
        e["ovpn_port"] = r["ovpn_port"]
    if "extra" in keys and r["extra"]:
        e.update(json.loads(r["extra"]))
    return {
        k: v
        for k, v in e.items()
        if v is not None or k in ("purity", "probe_ms", "ovpn", "sources")
    }


# Columns for pool-wide scans: everything except the big ovpn/sources
# blobs. extra is small (deductions/mobile) and merge/sweep need it.
_LIGHT_COLS = _POOL_COLS + ["extra"]


def _upsert(con, e):
    row = _entry_to_row(e)
    cols = _POOL_COLS + ["sources", "ovpn", "extra"]
    con.execute(
        f"INSERT INTO nodes ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})"
        " ON CONFLICT(host,proto) DO UPDATE SET "
        + ",".join(f"{c}=excluded.{c}" for c in cols if c not in ("host", "proto")),
        [row[c] for c in cols],
    )


def load_pool():
    with state.pool_lock:
        con = _db()
        try:
            return {
                f"{r['host']}|{r['proto']}": _row_to_entry(r)
                for r in con.execute("SELECT * FROM nodes")
            }
        finally:
            con.close()


def load_pool_meta():
    """Whole pool without ovpn/sources blobs (collect/rank scans)."""
    with state.pool_lock:
        con = _db()
        try:
            return {
                f"{r['host']}|{r['proto']}": _row_to_entry(r)
                for r in con.execute(
                    f"SELECT {','.join(_LIGHT_COLS)} FROM nodes"
                )
            }
        finally:
            con.close()


def get_ovpn_map(keys):
    """{(host, proto): ovpn dict} for the given keys, on demand only."""
    keys = list(keys)
    if not keys:
        return {}
    out = {}
    with state.pool_lock:
        con = _db()
        try:
            for i in range(0, len(keys), 400):
                chunk = keys[i:i + 400]
                where = " OR ".join("(host=? AND proto=?)" for _ in chunk)
                args = [v for pair in chunk for v in pair]
                for r in con.execute(
                    f"SELECT host, proto, ovpn FROM nodes WHERE {where}", args
                ):
                    if r["ovpn"]:
                        out[(r["host"], r["proto"])] = json.loads(r["ovpn"])
            return out
        finally:
            con.close()


def apply_collect(full_upserts, partial_updates, delete_keys):
    """Incremental collect write in one transaction.

    full_upserts: complete entries (snapshot nodes, ovpn included).
    partial_updates: (host, proto, fields) for sweep/probe touches on
    pooled nodes; only the named columns change, ovpn/sources and the
    rest of extra stay as stored. delete_keys: (host, proto) pruned.
    Replaces the old load-all + rewrite-all save_pool on the collect
    path, which re-serialized every node's ovpn config each round.
    """
    with state.pool_lock:
        con = _db()
        try:
            with con:
                if delete_keys:
                    con.executemany(
                        "DELETE FROM nodes WHERE host=? AND proto=?",
                        list(delete_keys),
                    )
                for e in full_upserts:
                    _upsert(con, e)
                for host, proto, fields in partial_updates:
                    cols = {k: v for k, v in fields.items() if k in _POOL_COLS}
                    extra = {
                        k: v for k, v in fields.items() if k not in _POOL_COLS
                    }
                    for c in ("proxy_flag", "hosting", "favorite", "manual_block"):
                        if c in cols and cols[c] is not None:
                            cols[c] = 1 if cols[c] else 0
                    sets = [f"{c}=?" for c in cols]
                    args = list(cols.values())
                    if extra:
                        sets.append(
                            "extra=json_patch(COALESCE(extra,'{}'), ?)"
                        )
                        args.append(json.dumps(extra))
                    if sets:
                        con.execute(
                            f"UPDATE nodes SET {','.join(sets)}"
                            " WHERE host=? AND proto=?",
                            args + [host, proto],
                        )
        finally:
            con.close()


def recent_country_counts(hours=1):
    """[(country, count)] for nodes seen recently; dashboard top list."""
    with state.pool_lock:
        con = _db()
        try:
            return [
                (r[0] or "?", r[1])
                for r in con.execute(
                    "SELECT country, COUNT(*) FROM nodes"
                    " WHERE last_seen>=? GROUP BY country"
                    " ORDER BY COUNT(*) DESC LIMIT 3",
                    (time.time() - hours * 3600,),
                )
            ]
        finally:
            con.close()


def save_pool(pool):
    """Replace table contents atomically without hitting SQL variable limits."""
    with state.pool_lock:
        con = _db()
        try:
            with con:
                existing = {
                    (r["host"], r["proto"])
                    for r in con.execute("SELECT host, proto FROM nodes")
                }
                entries = [
                    e for e in pool.values() if e.get("host") and e.get("proto")
                ]
                desired = {(e["host"], e["proto"]) for e in entries}
                to_delete = list(existing - desired)
                if to_delete:
                    con.executemany(
                        "DELETE FROM nodes WHERE host=? AND proto=?",
                        to_delete,
                    )
                for e in entries:
                    _upsert(con, e)
        finally:
            con.close()


def delete_countries(countries):
    """Delete nodes belonging to the given ISO country codes directly in SQL."""
    codes = sorted({str(c).strip().upper() for c in (countries or []) if str(c).strip()})
    if not codes:
        return 0
    with state.pool_lock:
        con = _db()
        try:
            with con:
                cur = con.execute(
                    "DELETE FROM nodes WHERE UPPER(country) IN (%s)"
                    % ",".join("?" for _ in codes),
                    codes,
                )
                return cur.rowcount
        finally:
            con.close()


def pool_count():
    with state.pool_lock:
        con = _db()
        try:
            return con.execute("SELECT COUNT(*) FROM nodes").fetchone()[0]
        finally:
            con.close()


def get_node(host, proto=None):
    with state.pool_lock:
        con = _db()
        try:
            q = "SELECT * FROM nodes WHERE host=?"
            args = [host]
            if proto:
                q += " AND proto LIKE ?"
                args.append(str(proto).lower().split("-")[0] + "%")
            r = con.execute(q + " ORDER BY last_seen DESC LIMIT 1", args).fetchone()
            return _row_to_entry(r) if r else None
        finally:
            con.close()


def _find_light(con, host, proto=None):
    q = f"SELECT {','.join(_LIGHT_COLS)} FROM nodes WHERE host=?"
    args = [host]
    if proto:
        q += " AND proto LIKE ?"
        args.append(str(proto).lower().split("-")[0] + "%")
    r = con.execute(q + " ORDER BY last_seen DESC LIMIT 1", args).fetchone()
    return _row_to_entry(r) if r else None


def update_node(host, proto=None, **fields):
    """Patch columns of one node (favorite/manual_block/probe/counters).

    Light select + partial update: never loads or rewrites the ovpn blob.
    """
    with state.pool_lock:
        con = _db()
        try:
            e = _find_light(con, host, proto)
        finally:
            con.close()
        if not e:
            return None
        apply_collect([], [(e["host"], e["proto"], fields)], [])
        e.update(fields)
        return e


def record_dial_fail(host, proto=None):
    with state.pool_lock:
        con = _db()
        try:
            e = _find_light(con, host, proto)
        finally:
            con.close()
        if not e:
            return None
        return update_node(
            host, proto,
            last_fail_at=time.time(),
            fail_count=(e.get("fail_count") or 0) + 1,
            dial_fail=(e.get("dial_fail") or 0) + 1,
        )


def record_dial_ok(host, proto=None):
    with state.pool_lock:
        con = _db()
        try:
            e = _find_light(con, host, proto)
        finally:
            con.close()
        if not e:
            return None
        return update_node(host, proto, dial_ok=(e.get("dial_ok") or 0) + 1)


def manual_blocked():
    """Return (hosts, ips) blacklisted by hand."""
    with state.pool_lock:
        con = _db()
        try:
            rows = con.execute(
                "SELECT host, ip FROM nodes WHERE manual_block=1"
            ).fetchall()
            return (
                {r["host"] for r in rows},
                {r["ip"] for r in rows if r["ip"]},
            )
        finally:
            con.close()


def query_pool(
    country="",
    min_purity=-1,
    seen_max="",
    sess_min="",
    sess_max="",
    score_min="",
    score_max="",
    proto="",
    seen_min="",
    flag="",
    page=1,
    per_page=20,
    countries=None,
    protocols=None,
    search="",
    sort="probe",
):
    """Pool-page filtering in SQL. flag: ''|favorite|blocked.

    sort: 'probe' (default) puts untested / longest-untested nodes
    first so manual batch probing works through the backlog;
    'recent' is plain last-seen order.
    """
    probe_order = (
        "(probe_at IS NOT NULL AND probe_at>0) ASC,"
        " COALESCE(probe_at,0) ASC,"
        " (probe_ms IS NULL) ASC, probe_ms ASC, last_seen DESC"
    )
    order = {"probe": probe_order,
             "recent": "last_seen DESC, favorite DESC"}.get(sort, probe_order)
    page = max(1, state.toint(page, 1))
    per_page = max(1, min(2000, state.toint(per_page, 20)))
    where, args = [], []
    if country:
        where.append("UPPER(country)=?")
        args.append(country.upper())
    if countries is not None:
        scoped_countries = sorted(
            {str(c).strip().upper() for c in countries if str(c).strip()}
        )
        if scoped_countries:
            where.append(
                "UPPER(country) IN (%s)" % ",".join("?" for _ in scoped_countries)
            )
            args.extend(scoped_countries)
        else:
            where.append("1=0")
    if min_purity is not None and min_purity >= 0:
        where.append("purity IS NOT NULL AND purity>=?")
        args.append(min_purity)
    now = time.time()
    if seen_max != "":
        where.append("last_seen>=?")
        args.append(now - state.toint(seen_max, 10**9) * 60)
    if sess_min != "":
        where.append("sessions>=?")
        args.append(state.toint(sess_min))
    if sess_max != "":
        where.append("sessions<=?")
        args.append(state.toint(sess_max, 10**9))
    if score_min != "":
        where.append("COALESCE(score,0)>=?")
        args.append(state.toint(score_min) * 10000)
    if score_max != "":
        where.append("COALESCE(score,0)<=?")
        args.append(state.toint(score_max, 10**9) * 10000)
    if proto:
        where.append("proto LIKE ?")
        args.append(str(proto).lower() + "%")
    if protocols is not None:
        scoped_protocols = sorted(
            {
                str(p).strip().lower()
                for p in protocols
                if str(p).strip().lower() in ("udp", "tcp")
            }
        )
        if scoped_protocols:
            where.append(
                "(" + " OR ".join("proto LIKE ?" for _ in scoped_protocols) + ")"
            )
            args.extend(p + "%" for p in scoped_protocols)
        else:
            where.append("1=0")
    if seen_min != "":
        where.append("COALESCE(seen_count,0)>=?")
        args.append(state.toint(seen_min))
    if flag == "favorite":
        where.append("favorite=1")
    elif flag == "blocked":
        where.append("manual_block=1")
    if search:
        term = (
            str(search)
            .strip()[:100]
            .replace("!", "!!")
            .replace("%", "!%")
            .replace("_", "!_")
        )
        if term:
            where.append(
                "(host LIKE ? ESCAPE '!' OR ip LIKE ? ESCAPE '!' "
                "OR COALESCE(operator,'') LIKE ? ESCAPE '!')"
            )
            args.extend([f"%{term}%"] * 3)
    w = (" WHERE " + " AND ".join(where)) if where else ""
    with state.pool_lock:
        con = _db()
        try:
            total = con.execute(f"SELECT COUNT(*) FROM nodes{w}", args).fetchone()[0]
            all_countries = [
                r[0]
                for r in con.execute(
                    "SELECT DISTINCT country FROM nodes ORDER BY country"
                )
            ]
            # Light columns only: ovpn configs (KBs each) stay in the DB;
            # has_config/ovpn_port cover the pool page, batch probe loads
            # configs on demand via get_ovpn_map.
            rows = [
                _row_to_entry(r)
                for r in con.execute(
                    f"SELECT {','.join(_LIGHT_COLS)},"
                    " (ovpn IS NOT NULL) AS has_config,"
                    " json_extract(ovpn, '$.port') AS ovpn_port"
                    f" FROM nodes{w} ORDER BY {order} LIMIT ? OFFSET ?",
                    args + [per_page, (page - 1) * per_page],
                )
            ]
            return rows, total, all_countries
        finally:
            con.close()


def merge_pool(pool, nodes, now=None):
    """Fold one live-API snapshot into the observed pool."""
    now = now or time.time()
    for n in nodes:
        proto = str(n["ovpn"]["proto"]).lower()
        key = f"{n['host']}|{proto}"
        e = pool.get(key)
        if e is None:
            e = {
                "host": n["host"],
                "first_seen": now,
                "seen_count": 0,
                "purity": None,
                "purity_at": 0,
            }
            pool[key] = e
        e.update(
            ip=n["ip"],
            country=n["country"],
            proto=proto,
            sessions=n["sessions"],
            ping=n["ping"],
            score=n["score"],
            uptime_h=n.get("uptime_h"),
            total_users=n.get("total_users"),
            speed_bps=n.get("speed_bps"),
            total_traffic=n.get("total_traffic"),
            log_type=n.get("log_type"),
            operator=n.get("operator"),
            source=n.get("source"),
            sources=n.get("sources"),
            ovpn=n["ovpn"],
            last_seen=now,
        )
        e["seen_count"] += 1
        e["sessions_min"] = min(e.get("sessions_min", n["sessions"]), n["sessions"])
    # Prune nodes not seen for 7 days (manual favorite/block marks persist).
    return {
        k: e
        for k, e in pool.items()
        if now - e["last_seen"] < 7 * 86400
        or e.get("favorite")
        or e.get("manual_block")
    }


def pool_summary(pool=None):
    now = time.time()
    last_fetch = state.get_last_fetch()
    if pool is None:
        with state.pool_lock:
            con = _db()
            try:
                q = lambda sql, a=(): con.execute(sql, a).fetchone()[0]
                oldest = q("SELECT MIN(first_seen) FROM nodes") or now
                return {
                    "pool_size": q("SELECT COUNT(*) FROM nodes"),
                    "recent_1h": q(
                        "SELECT COUNT(*) FROM nodes WHERE last_seen>=?",
                        (now - 3600,),
                    ),
                    "last_fetch": last_fetch,
                    "purity_measured_recent": q(
                        "SELECT COUNT(*) FROM nodes WHERE last_seen>=?"
                        " AND purity IS NOT NULL",
                        (now - 3600,),
                    ),
                    "oldest_first_seen_age_h": round((now - oldest) / 3600, 1),
                    # Real probe coverage, last 2h: probed = probe_at
                    # stamped (pass or fail), ok = probe_ms recorded.
                    "probe_2h_total": q(
                        "SELECT COUNT(*) FROM nodes WHERE probe_at>=?",
                        (now - 7200,),
                    ),
                    "probe_2h_ok": q(
                        "SELECT COUNT(*) FROM nodes WHERE probe_at>=?"
                        " AND probe_ms IS NOT NULL",
                        (now - 7200,),
                    ),
                    "probe_last_at": q(
                        "SELECT MAX(probe_at) FROM nodes") or 0,
                }
            finally:
                con.close()
    recent = [e for e in pool.values() if now - e["last_seen"] < 3600]
    measured = [e for e in recent if e.get("purity") is not None]
    probed_2h = [e for e in pool.values()
                  if (e.get("probe_at") or 0) >= now - 7200]
    oldest = (
        min(e.get("first_seen", now) for e in pool.values()) if pool else now
    )
    return {
        "pool_size": len(pool),
        "recent_1h": len(recent),
        "last_fetch": last_fetch,
        "purity_measured_recent": len(measured),
        "oldest_first_seen_age_h": round((now - oldest) / 3600, 1) if pool else 0,
        "probe_2h_total": len(probed_2h),
        "probe_2h_ok": len([e for e in probed_2h
                             if e.get("probe_ms") is not None]),
        "probe_last_at": max((e.get("probe_at") or 0
                               for e in pool.values()), default=0),
    }
