"""Unit tests for the vgcore package."""

import base64
import json
from pathlib import Path
import tempfile
import time
import unittest

from app.vgcore import (
    PURITY_PRESETS,
    fetch,
    is_source_enabled,
    normalize_purity_profile,
    pool_store,
    purity as purity_fn,
    ranking,
    score_exit,
    score_exit_detail,
    state,
)


def _sample_node(host="h1", country="JP", proto="udp", sessions=40, ping=20, score=300000):
    return {
        "host": host,
        "ip": "203.0.113.10",
        "country": country,
        "sessions": sessions,
        "ping": ping,
        "score": score,
        "ovpn": {
            "host": "203.0.113.10",
            "port": 1194,
            "proto": proto,
            "cipher": "AES-128-CBC",
            "auth": "SHA1",
            "ca": "CA-DATA",
            "cert": "",
            "key": "",
        },
    }


class CoreTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig_db = state.POOL_DB
        self._orig_ready = state._db_ready
        self._orig_work = state.WORK
        self._orig_blacklist = set(state.BLACKLIST)
        state.WORK = self._tmp.name
        state.POOL_DB = str(Path(self._tmp.name) / "pool.db")
        state._db_ready = False
        state.BLACKLIST = set()

    def tearDown(self):
        state.POOL_DB = self._orig_db
        state._db_ready = self._orig_ready
        state.WORK = self._orig_work
        state.BLACKLIST = self._orig_blacklist
        self._tmp.cleanup()

    def test_save_pool_handles_many_nodes_and_diff_deletes(self):
        # Exceed old 999-parameter SQLite limit (550 * 2 = 1100 > 999).
        pool = {}
        now = time.time()
        for i in range(550):
            host = f"node-{i}"
            pool[f"{host}|udp"] = {
                "host": host,
                "proto": "udp",
                "ip": f"10.0.{i // 256}.{i % 256}",
                "country": "JP",
                "sessions": 10,
                "ping": 15,
                "score": 100000,
                "first_seen": now,
                "last_seen": now,
                "seen_count": 1,
            }
        pool_store.save_pool(pool)
        self.assertEqual(pool_store.pool_count(), 550)

        # Remove 50 entries via diff-based delete.
        trimmed = {k: v for k, v in list(pool.items())[:500]}
        pool_store.save_pool(trimmed)
        self.assertEqual(pool_store.pool_count(), 500)

    def test_delete_countries(self):
        now = time.time()
        pool = {
            "jp|udp": {"host": "jp", "proto": "udp", "country": "JP", "first_seen": now, "last_seen": now, "seen_count": 1},
            "cn|udp": {"host": "cn", "proto": "udp", "country": "CN", "first_seen": now, "last_seen": now, "seen_count": 1},
        }
        pool_store.save_pool(pool)
        deleted = pool_store.delete_countries(["cn"])
        self.assertEqual(deleted, 1)
        self.assertIsNotNone(pool_store.get_node("jp"))
        self.assertIsNone(pool_store.get_node("cn"))

    def test_query_pool_clamps_negative_page(self):
        now = time.time()
        pool_store.save_pool({
            "h|udp": {"host": "h", "proto": "udp", "country": "JP", "sessions": 10, "first_seen": now, "last_seen": now, "seen_count": 1}
        })
        rows, total, _ = pool_store.query_pool(page=0, per_page=0)
        self.assertEqual(total, 1)
        self.assertEqual(len(rows), 1)

    def test_pool_summary_probe_coverage_2h(self):
        now = time.time()
        base = {"proto": "udp", "country": "JP", "sessions": 10,
                "first_seen": now, "last_seen": now, "seen_count": 1}
        pool_store.save_pool({
            "ok|udp": {**base, "host": "ok",
                       "probe_at": now - 600, "probe_ms": 30},
            "fail|udp": {**base, "host": "fail",
                         "probe_at": now - 1200, "probe_ms": None},
            "stale|udp": {**base, "host": "stale",
                          "probe_at": now - 3 * 3600, "probe_ms": 10},
            "never|udp": {**base, "host": "never"},
        })
        summary = pool_store.pool_summary()
        self.assertEqual(summary["probe_2h_total"], 2)
        self.assertEqual(summary["probe_2h_ok"], 1)
        self.assertEqual(summary["probe_last_at"], now - 600)

    def test_query_pool_probe_sort_untested_first(self):
        now = time.time()
        base = {"proto": "udp", "country": "JP", "sessions": 10,
                "first_seen": now, "seen_count": 1}
        pool_store.save_pool({
            "fresh-ok|udp": {**base, "host": "fresh-ok",
                             "last_seen": now,
                             "probe_at": now - 60, "probe_ms": 20},
            "old-ok|udp": {**base, "host": "old-ok",
                           "last_seen": now,
                           "probe_at": now - 3600, "probe_ms": 200},
            "old-fail|udp": {**base, "host": "old-fail",
                             "last_seen": now,
                             "probe_at": now - 3600, "probe_ms": None},
            "never|udp": {**base, "host": "never",
                          "last_seen": now - 7200},
        })
        rows, _, _ = pool_store.query_pool()
        self.assertEqual([r["host"] for r in rows],
                         ["never", "old-ok", "old-fail", "fresh-ok"])
        rows, _, _ = pool_store.query_pool(sort="recent")
        self.assertEqual(rows[-1]["host"], "never")
        # Unknown sort falls back to probe order, not an error.
        rows, _, _ = pool_store.query_pool(sort="bogus")
        self.assertEqual(rows[0]["host"], "never")

    def test_light_pool_and_partial_update_keep_ovpn(self):
        now = time.time()
        pool_store.save_pool({
            "h|udp": {"host": "h", "proto": "udp", "country": "JP",
                      "sessions": 10, "first_seen": now, "last_seen": now,
                      "seen_count": 1,
                      "ovpn": {"host": "10.0.0.1", "port": 1194,
                               "proto": "udp", "ca": "C" * 100}}
        })
        meta = pool_store.load_pool_meta()
        self.assertIsNone(meta["h|udp"]["ovpn"])
        rows, total, _ = pool_store.query_pool()
        self.assertTrue(rows[0]["has_config"])
        self.assertEqual(rows[0]["ovpn_port"], 1194)
        self.assertIsNone(rows[0]["ovpn"])
        pool_store.apply_collect(
            [], [("h", "udp", {"probe_ms": 12, "deductions": ["x"]})], [])
        node = pool_store.get_node("h")
        self.assertEqual(node["ovpn"]["port"], 1194)
        self.assertEqual(node["probe_ms"], 12)
        self.assertEqual(node["deductions"], ["x"])
        self.assertEqual(
            pool_store.get_ovpn_map([("h", "udp")])[("h", "udp")]["port"],
            1194)

    def test_parse_csv_and_source_label(self):
        ovpn = "remote 198.51.100.5 1194\nproto udp\ncipher AES-128-CBC\nauth SHA1\n<ca>\nCERT\n</ca>\n"
        b64 = base64.b64encode(ovpn.encode()).decode()
        row = ",".join([
            "vpn1", "198.51.100.5", "300000", "25", "10000000", "Japan", "JP",
            "42", "36000000", "100", "999999", "2weeks", "op-name", "", b64,
        ])
        nodes = fetch.parse_csv(f"*vpn_servers\n#header\n{row}\n", source="test")
        self.assertEqual(len(nodes), 1)
        self.assertEqual(nodes[0]["host"], "vpn1")
        self.assertEqual(nodes[0]["ovpn"]["port"], 1194)
        self.assertEqual(fetch._source_label("https://fwd.example.com/secret"), "fwd.example.com")
        self.assertTrue(fetch._source_label("http:malformed"))

    def test_rank_normalizes_uppercase_proto(self):
        now = time.time()
        node = _sample_node(host="upper", proto="UDP", sessions=40)
        ranked = ranking.rank([node], {"countries": ["JP"], "protocols": ["udp"]}, {}, now=now)
        self.assertEqual(len(ranked), 1)
        self.assertEqual(ranked[0]["host"], "upper")

    def test_rank_isp_fields_do_not_gate_on_operator_name(self):
        # Pool operator is the node owner's name, not the ISP: isp
        # include/exclude must not filter candidates (exit stage judges
        # with real ip-api isp/as), else a whitelist empties the pool.
        now = time.time()
        nodes = [
            {**_sample_node(host="a"), "operator": "Taro's owner"},
            {**_sample_node(host="b"), "operator": "SoftBank bbtec"},
            {**_sample_node(host="c"), "operator": ""},
        ]
        req = {"countries": ["JP"], "protocols": ["udp"],
               "isp_include": ["ntt", "ocn"], "isp_exclude": ["bbtec"]}
        hosts = {n["host"] for n in ranking.rank(
            [dict(n) for n in nodes], req, {}, now=now)}
        self.assertEqual(hosts, {"a", "b", "c"})

    def test_isp_mismatch_asn_and_case_insensitive(self):
        self.assertIsNone(ranking.isp_mismatch(
            "AS20055", "", "Ziply Fiber", "AS20055 Ziply Fiber, LLC"))
        self.assertIn("excluded", ranking.isp_mismatch(
            "", "as17676", "SoftBank BBTEC", "AS17676 SoftBank Corp."))
        self.assertIn("not in include", ranking.isp_mismatch(
            ["ziply"], "", "Commufa", "AS18126 Chubu"))
        self.assertIsNone(ranking.isp_mismatch(["ziply"], ["bbtec"], "", None))
        self.assertIsNone(ranking.isp_mismatch("", "", "anything", "AS1"))

    def test_score_exit_dedupes_operators_in_strict_mode(self):
        sc, notes = score_exit(
            [
                {"source": "proxycheck", "risk": 50, "vpn": True, "operator": "NordVPN"},
                {"source": "ipapi.is", "vpn": True, "vpn_service": "NordVPN"},
            ],
            profile=PURITY_PRESETS["strict"],
        )
        self.assertLessEqual(sc, 20)
        op_notes = [n for n in notes if n.startswith("operator ")]
        self.assertEqual(op_notes, ["operator NordVPN cap 20"])

    def test_score_exit_weighted_profile_avoids_overly_strict_single_source(self):
        attrs = [
            {"source": "ip-api", "proxy": False, "hosting": False, "mobile": False},
            {"source": "proxycheck", "risk": 50, "vpn": True, "operator": "SomeVPN"},
        ]
        strict_score, _ = score_exit(attrs, profile=PURITY_PRESETS["strict"])
        balanced_score, _ = score_exit(attrs, profile=PURITY_PRESETS["balanced"])
        relaxed_score, _ = score_exit(attrs, profile=PURITY_PRESETS["relaxed"])
        self.assertLessEqual(strict_score, 20)
        self.assertGreater(balanced_score, strict_score)
        self.assertGreater(relaxed_score, balanced_score)

    def test_purity_profile_source_and_field_toggles(self):
        attrs = [
            {"source": "ip-api", "proxy": True, "hosting": False, "mobile": False},
            {"source": "ipapi.is", "datacenter": True, "vpn": False, "proxy": False, "tor": False, "abuser": False, "mobile": False, "crawler": False},
        ]
        prof = normalize_purity_profile({
            "mode": "weighted",
            "sources": {
                "ip-api": {"enabled": False, "weight": 1.0},
                "ipapi.is": {"enabled": True, "weight": 1.0},
            },
            "fields": {
                "datacenter": {"enabled": False, "weight": 35},
            },
        })
        self.assertFalse(is_source_enabled(prof, "ip-api"))
        self.assertTrue(is_source_enabled(prof, "ipapi.is"))
        detail = score_exit_detail(attrs, profile=prof)
        self.assertEqual(detail["score"], 100)
        self.assertEqual(detail["used_sources"], ["ipapi.is"])
        self.assertEqual(detail["mode"], "weighted")

    def test_safe_filename_part_blocks_traversal(self):
        self.assertNotIn("..", state.safe_filename_part("../../etc/passwd"))
        self.assertNotIn("/", state.safe_filename_part("../../etc/passwd"))
        self.assertEqual(state.safe_filename_part("///"), "item")

    def test_atomic_write_json_roundtrip(self):
        target = Path(self._tmp.name) / "data.json"
        state.atomic_write_json(str(target), {"ok": True, "n": 42}, mode=0o600)
        self.assertEqual(state.read_json(str(target)), {"ok": True, "n": 42})

class CoarseSweepTests(unittest.TestCase):
    def test_pool_sweep_never_spends_quota_sources(self):
        import json as _json
        from unittest import mock
        from app.vgcore import purity_providers as pp
        now = time.time()
        pool = {
            "h1|udp": {"host": "h1", "ip": "203.0.113.1", "country": "JP",
                       "proto": "udp", "sessions": 40, "ping": 10,
                       "last_seen": now, "purity": 90,
                       "purity_source": "scamalytics", "purity_at": now},
            "h2|udp": {"host": "h2", "ip": "203.0.113.2", "country": "JP",
                       "proto": "udp", "sessions": 40, "ping": 10,
                       "last_seen": now},
        }
        batch = _json.dumps([
            {"query": "203.0.113.1", "proxy": False, "hosting": False,
             "mobile": False},
            {"query": "203.0.113.2", "proxy": True, "hosting": True,
             "mobile": False},
        ]).encode()

        class Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return batch

        with mock.patch.object(pp.state, "POOL_COUNTRIES", ["JP"]), \
             mock.patch.object(pp.state, "SCAMALYTICS",
                               {"user": "u", "key": "k"}), \
             mock.patch.object(pp, "check_purity_scamalytics") as scam, \
             mock.patch.object(pp, "check_purity_proxycheck") as pc, \
             mock.patch.object(pp.urllib.request, "urlopen",
                               return_value=Resp()):
            done = pp.purity_sweep(pool)
        self.assertEqual(done, 2)
        scam.assert_not_called()
        pc.assert_not_called()
        self.assertEqual(pool["h1|udp"]["purity"], 100)
        self.assertEqual(pool["h1|udp"]["purity_source"], "ip-api")
        self.assertEqual(pool["h2|udp"]["purity"], 20)
        self.assertTrue(pool["h2|udp"]["hosting"])



class PerSourceIntervalTests(unittest.TestCase):
    """Per-source collect intervals: due check + subset fetch + tick."""

    def setUp(self):
        self._orig = (list(state.EXTRA_CSV_URLS), state.FETCH_PROXY_URL,
                      dict(state.SOURCE_LAST_FETCH))
        state.EXTRA_CSV_URLS = [
            "https://vg.zro.qzz.io/secret-a",
            "https://vg.nxova.de5.net/secret-b",
        ]
        state.FETCH_PROXY_URL = ""
        state.SOURCE_LAST_FETCH.clear()

    def tearDown(self):
        (state.EXTRA_CSV_URLS, state.FETCH_PROXY_URL,
         last) = self._orig
        state.SOURCE_LAST_FETCH.clear()
        state.SOURCE_LAST_FETCH.update(last)

    def test_source_labels_use_host_without_secret_path(self):
        self.assertEqual(
            fetch.source_labels(),
            ["direct", "mirror-data", "vg.zro.qzz.io", "vg.nxova.de5.net"],
        )

    def test_due_sources_default_and_per_source(self):
        from app.vgcore import collection
        now = 100000.0
        labels = fetch.source_labels()
        # Never attempted: everything due (startup = old behavior).
        self.assertEqual(
            collection.due_sources(now, {}, {}, 30, labels), labels)
        last = {label: now - 6 * 60 for label in labels}
        intervals = {"vg.zro.qzz.io": 5, "vg.nxova.de5.net": 60}
        # 6min elapsed: CF (5) due, default-30 and Vercel-60 not.
        self.assertEqual(
            collection.due_sources(now, last, intervals, 30, labels),
            ["vg.zro.qzz.io"],
        )
        last = {label: now - 31 * 60 for label in labels}
        self.assertEqual(
            collection.due_sources(now, last, intervals, 30, labels),
            ["direct", "mirror-data", "vg.zro.qzz.io"],
        )

    def test_fetch_nodes_only_pulls_due_sources(self):
        from unittest import mock
        pulled = []

        def fake_csv(url, proxy=""):
            pulled.append(url)
            return ""

        with mock.patch.object(fetch, "_fetch_csv", side_effect=fake_csv):
            fetch.fetch_nodes(pool_size=1000, only={"vg.zro.qzz.io"})
        self.assertEqual(pulled, ["https://vg.zro.qzz.io/secret-a"])
        stats = state.get_last_fetch()
        self.assertIn("vg.zro.qzz.io", stats)
        self.assertNotIn("direct", stats)

    def test_collector_tick_pulls_only_due(self):
        from unittest import mock
        from app.vgcore import collection
        clock = [100000.0]
        rounds = []

        def fake_collect(only=None):
            rounds.append(set(only or []))
            for label in (only or []):
                state.SOURCE_LAST_FETCH[label] = clock[0]

        def fake_sleep(_secs):
            clock[0] += 60

        with mock.patch.object(collection, "collect_once",
                               side_effect=fake_collect):
            collection.collector(
                interval=lambda: {
                    "default_min": 30,
                    "intervals": {"vg.zro.qzz.io": 5,
                                  "vg.nxova.de5.net": 60},
                },
                tick=60,
                _now=lambda: clock[0],
                _sleep=fake_sleep,
                _max_rounds=7,
            )
        # Round 1 all due; then only CF every 5 ticks.
        self.assertEqual(rounds[0], set(fetch.source_labels()))
        self.assertEqual(rounds[1:], [{"vg.zro.qzz.io"}])


class CollectGateTests(unittest.TestCase):
    """ip-api coarse gate at collect time + per-round new/rejected counts."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig = (state.POOL_DB, state._db_ready, state.WORK,
                      set(state.BLACKLIST))
        state.WORK = self._tmp.name
        state.POOL_DB = str(Path(self._tmp.name) / "pool.db")
        state._db_ready = False
        state.BLACKLIST = set()
        state.set_last_fetch({})

    def tearDown(self):
        (state.POOL_DB, state._db_ready, state.WORK,
         state.BLACKLIST) = self._orig
        self._tmp.cleanup()

    def _node(self, host, ip):
        n = _sample_node(host=host)
        n["ip"] = ip
        n["ovpn"] = {**n["ovpn"], "host": ip}
        return n

    def _seed(self, host, ip, **extra):
        now = time.time()
        e = {"host": host, "proto": "udp", "ip": ip, "country": "JP",
             "sessions": 10, "first_seen": now, "last_seen": now,
             "seen_count": 3}
        e.update(extra)
        pool = pool_store.load_pool()
        pool[f"{host}|udp"] = e
        pool_store.save_pool(pool)

    def _collect(self, nodes, batch, sweep=None):
        from unittest import mock
        from app.vgcore import collection
        with mock.patch.object(collection, "fetch_nodes",
                               return_value=nodes), \
             mock.patch.object(collection, "ip_api_batch",
                               return_value=batch), \
             mock.patch.object(collection, "purity_sweep",
                               side_effect=sweep or (lambda pool: 0)), \
             mock.patch.object(collection, "probe_sweep",
                               return_value=0):
            return collection.collect_once()

    def test_new_proxy_hosting_nodes_never_enter_pool(self):
        nodes = [self._node("clean", "203.0.113.1"),
                 self._node("dirty", "203.0.113.2"),
                 self._node("hosted", "203.0.113.3")]
        batch = {
            "203.0.113.1": {"query": "203.0.113.1", "proxy": False,
                            "hosting": False, "mobile": False},
            "203.0.113.2": {"query": "203.0.113.2", "proxy": True,
                            "hosting": False, "mobile": False},
            "203.0.113.3": {"query": "203.0.113.3", "proxy": False,
                            "hosting": True, "mobile": False},
        }
        pool = self._collect(nodes, batch)
        self.assertEqual(set(pool), {"clean|udp"})
        self.assertEqual(pool["clean|udp"]["purity"], 100)
        stats = state.get_last_fetch()
        self.assertEqual(stats["_new"], 1)
        self.assertEqual(stats["_coarse_rejected"], 2)
        self.assertEqual(stats["_coarse_rejected_new"], 2)
        self.assertEqual(stats["_coarse_deleted_old"], 0)
        self.assertEqual(stats["_pool_total"], 1)
        self.assertIsNone(pool_store.get_node("dirty"))

    def test_flagged_old_node_deleted_favorite_and_block_exempt(self):
        self._seed("old-dirty", "203.0.113.4")
        self._seed("old-fav", "203.0.113.5", favorite=True)
        self._seed("old-block", "203.0.113.6", manual_block=True)

        def sweep(pool):
            for e in pool.values():
                e["proxy_flag"] = True
            return len(pool)

        pool = self._collect([], {}, sweep=sweep)
        self.assertNotIn("old-dirty|udp", pool)
        self.assertIn("old-fav|udp", pool)
        self.assertIn("old-block|udp", pool)
        self.assertTrue(pool["old-fav|udp"]["proxy_flag"])
        stats = state.get_last_fetch()
        self.assertEqual(stats["_new"], 0)
        self.assertEqual(stats["_coarse_rejected"], 1)
        self.assertEqual(stats["_coarse_rejected_new"], 0)
        self.assertEqual(stats["_coarse_deleted_old"], 1)
        self.assertEqual(stats["_pool_total"], 2)

    def test_dirty_new_and_flagged_old_counted_separately_once(self):
        # Snapshot dirty new node counts only as rejected_new (pre-screen
        # removes it, kept_pool must not recount); flagged stock counts
        # only as deleted_old.
        self._seed("old-dirty2", "203.0.113.8", proxy_flag=True)
        nodes = [self._node("dirty-new", "203.0.113.9"),
                 self._node("clean-new", "203.0.113.10")]
        batch = {
            "203.0.113.9": {"query": "203.0.113.9", "proxy": True,
                            "hosting": False, "mobile": False},
            "203.0.113.10": {"query": "203.0.113.10", "proxy": False,
                             "hosting": False, "mobile": False},
        }
        pool = self._collect(nodes, batch)
        self.assertEqual(set(pool), {"clean-new|udp"})
        stats = state.get_last_fetch()
        self.assertEqual(stats["_coarse_rejected_new"], 1)
        self.assertEqual(stats["_coarse_deleted_old"], 1)
        self.assertEqual(stats["_coarse_rejected"], 2)
        self.assertEqual(stats["_pool_total"], 1)

    def test_ip_api_failure_admits_new_nodes(self):
        # Batch failure / no result = unknown = pass, never dirty.
        pool = self._collect([self._node("unknown", "203.0.113.7")], {})
        self.assertIn("unknown|udp", pool)
        stats = state.get_last_fetch()
        self.assertEqual(stats["_new"], 1)
        self.assertEqual(stats["_coarse_rejected"], 0)
        self.assertEqual(stats["_coarse_rejected_new"], 0)
        self.assertEqual(stats["_coarse_deleted_old"], 0)


if __name__ == "__main__":
    unittest.main()
