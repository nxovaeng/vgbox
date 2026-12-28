import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.vgcore import pool_store, state
from app.pool_groups import group_navigation, line_scope, session_ceiling


class PoolGroupTests(unittest.TestCase):
    def test_line_scope_and_sessions_ceiling(self):
        line = {"whitelist": ["JP"], "protocols": ["udp"], "max_sessions": 50}
        self.assertEqual(line_scope(line), {
            "countries": ["JP"], "protocols": ["udp"], "sess_max": 50,
        })
        self.assertEqual(session_ceiling(line, "20"), "20")
        self.assertEqual(session_ceiling(line, "200"), "50")
        self.assertEqual(session_ceiling(None, "200"), "200")

    def test_group_navigation_counts_line_scopes(self):
        lines = [{"id": "jp", "name": "JP", "whitelist": ["JP"],
                  "protocols": ["udp"], "max_sessions": 50}]
        calls = []

        def query_pool(**kwargs):
            calls.append(kwargs)
            return [], 12 if not kwargs.get("countries") else 3, []

        groups = group_navigation(lines, query_pool)
        self.assertEqual([group["count"] for group in groups], [12, 3])
        self.assertEqual(calls[1]["countries"], ["JP"])
        self.assertEqual(calls[1]["protocols"], ["udp"])

    def test_sql_applies_country_protocol_and_session_scope(self):
        original_db = state.POOL_DB
        original_ready = state._db_ready
        with tempfile.TemporaryDirectory() as tmp:
            try:
                state.POOL_DB = str(Path(tmp) / "pool.db")
                state._db_ready = False
                con = pool_store._db()
                with con:
                    for host, proto, country, sessions in (
                        ("jp-udp", "udp", "JP", 20),
                        ("jp-tcp", "tcp", "JP", 20),
                        ("jp-busy", "udp", "JP", 80),
                        ("kr-udp", "udp", "KR", 10),
                    ):
                        pool_store._upsert(con, {
                            "host": host, "proto": proto, "country": country,
                            "sessions": sessions, "first_seen": 1,
                            "last_seen": 1, "seen_count": 1,
                        })
                con.close()
                rows, total, _ = pool_store.query_pool(
                    countries=["JP"], protocols=["udp"],
                    sess_max="50", page=1, per_page=20)
                self.assertEqual(total, 1)
                self.assertEqual(rows[0]["host"], "jp-udp")
                self.assertEqual(pool_store.query_pool(
                    countries=[], protocols=[], page=1, per_page=20)[1], 0)
                self.assertEqual(pool_store.query_pool(
                    search="%", page=1, per_page=20)[1], 0)
            finally:
                state.POOL_DB = original_db
                state._db_ready = original_ready


if __name__ == "__main__":
    unittest.main()
