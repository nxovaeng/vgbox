import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import app.prepare as prepare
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
        original_db = prepare.POOL_DB
        original_ready = prepare._db_ready
        with tempfile.TemporaryDirectory() as tmp:
            try:
                prepare.POOL_DB = str(Path(tmp) / "pool.db")
                prepare._db_ready = False
                con = prepare._db()
                with con:
                    for host, proto, country, sessions in (
                        ("jp-udp", "udp", "JP", 20),
                        ("jp-tcp", "tcp", "JP", 20),
                        ("jp-busy", "udp", "JP", 80),
                        ("kr-udp", "udp", "KR", 10),
                    ):
                        prepare._upsert(con, {
                            "host": host, "proto": proto, "country": country,
                            "sessions": sessions, "first_seen": 1,
                            "last_seen": 1, "seen_count": 1,
                        })
                con.close()
                rows, total, _ = prepare.query_pool(
                    countries=["JP"], protocols=["udp"],
                    sess_max="50", page=1, per_page=20)
                self.assertEqual(total, 1)
                self.assertEqual(rows[0]["host"], "jp-udp")
                self.assertEqual(prepare.query_pool(
                    countries=[], protocols=[], page=1, per_page=20)[1], 0)
                self.assertEqual(prepare.query_pool(
                    search="%", page=1, per_page=20)[1], 0)
            finally:
                prepare.POOL_DB = original_db
                prepare._db_ready = original_ready


if __name__ == "__main__":
    unittest.main()
