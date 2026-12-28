"""Unit tests for the refactored vgcore package and prepare compatibility facade."""

import base64
import json
from pathlib import Path
import tempfile
import time
import unittest

import app.prepare
from vgcore import (
    PURITY_PRESETS,
    fetch,
    is_source_enabled,
    normalize_purity_profile,
    pool_store,
    purity as purity_fn,
    ranking,
    runner,
    score_exit,
    score_exit_detail,
    server,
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


class CoreFacadeTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig_db = prepare.POOL_DB
        self._orig_ready = prepare._db_ready
        self._orig_work = prepare.WORK
        self._orig_blacklist = set(prepare.BLACKLIST)
        prepare.WORK = self._tmp.name
        prepare.POOL_DB = str(Path(self._tmp.name) / "pool.db")
        prepare._db_ready = False
        prepare.BLACKLIST = set()

    def tearDown(self):
        prepare.POOL_DB = self._orig_db
        prepare._db_ready = self._orig_ready
        prepare.WORK = self._orig_work
        prepare.BLACKLIST = self._orig_blacklist
        self._tmp.cleanup()

    def test_facade_forwards_state_mutations(self):
        prepare.BLACKLIST = {"CN"}
        self.assertEqual(state.BLACKLIST, {"CN"})
        prepare.POOL_DB = str(Path(self._tmp.name) / "other.db")
        self.assertEqual(state.POOL_DB, str(Path(self._tmp.name) / "other.db"))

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

    def test_standalone_dashboard_uses_template_file(self):
        html = server.render_dashboard()
        self.assertIn("<!doctype html>", html.lower())
        self.assertNotIn("innerHTML", html)
        self.assertNotIn("localStorage.", html)

    def test_do_switch_handles_missing_current_gracefully(self):
        class DummyProc:
            def poll(self):
                return None

        orig = dict(runner.runtime_state)
        try:
            runner.runtime_state.update(
                proc=DummyProc(),
                lease_until=time.time() + 60,
                current=None,
                exits=[{"ep": "ep0", "host": "h0"}, {"ep": "ep1", "host": "h1"}],
            )
            code, body = runner.do_switch({})
            self.assertEqual(code, 404)
            self.assertFalse(body["ready"])
        finally:
            runner.runtime_state.clear()
            runner.runtime_state.update(orig)

    def test_safe_filename_part_blocks_traversal(self):
        self.assertNotIn("..", state.safe_filename_part("../../etc/passwd"))
        self.assertNotIn("/", state.safe_filename_part("../../etc/passwd"))
        self.assertEqual(state.safe_filename_part("///"), "item")

    def test_atomic_write_json_roundtrip(self):
        target = Path(self._tmp.name) / "data.json"
        state.atomic_write_json(str(target), {"ok": True, "n": 42}, mode=0o600)
        self.assertEqual(state.read_json(str(target)), {"ok": True, "n": 42})


if __name__ == "__main__":
    unittest.main()
