"""Unit tests for panel config, validation, masking, and template rendering."""

import os
from pathlib import Path
import tempfile
import unittest

from jinja2 import Environment, FileSystemLoader

APP_DIR = Path(__file__).resolve().parent.parent / "app"

from app.panel import config as panel_config
from app.panel import lines_config


class PanelLogicTests(unittest.TestCase):
    def test_password_hashing_and_verification(self):
        digest = panel_config.hash_pw("correct-horse-battery-staple")
        self.assertTrue(digest.startswith("pbkdf2$"))
        self.assertTrue(panel_config.check_pw("correct-horse-battery-staple", digest))
        self.assertFalse(panel_config.check_pw("wrong-password", digest))
        self.assertFalse(panel_config.check_pw("x", "malformed"))

    def test_mask_settings_hides_all_secrets_including_proxy_url(self):
        raw = {
            "ipapi_is_key": "k1",
            "proxycheck_key": "k2",
            "abuseipdb_key": "k3",
            "entry_password": "pw",
            "fetch_proxy_url": "https://secret-token:8443",
            "scamalytics": {"user": "u", "key": "sk", "host": "api12.scamalytics.com", "daily_limit": 100},
            "panel_password_hash": "pbkdf2$abc$def",
            "api_token": "tok",
        }
        masked = panel_config.mask_settings(raw)
        for field in ("ipapi_is_key", "proxycheck_key", "abuseipdb_key", "entry_password", "fetch_proxy_url"):
            self.assertEqual(masked[field], "***")
        self.assertEqual(masked["scamalytics"]["key"], "***")
        self.assertEqual(masked["scamalytics"]["user"], "u")
        self.assertNotIn("panel_password_hash", masked)
        self.assertNotIn("api_token", masked)

    def test_normalize_line_validates_id_and_check_url(self):
        with self.assertRaises(ValueError):
            lines_config.normalize_line({"id": "../evil", "whitelist": ["JP"]})
        with self.assertRaises(ValueError):
            lines_config.normalize_line({"whitelist": ["JP"], "check_url": "javascript:alert(1)"})
        with self.assertRaises(ValueError):
            lines_config.normalize_line({"whitelist": []})
        with self.assertRaises(ValueError):
            lines_config.normalize_line({"whitelist": ["JP"], "entry_username": "u"})

        line = lines_config.normalize_line({
            "id": "jp_1",
            "name": "JP Main",
            "whitelist": "jp, kr",
            "check_url": "https://example.com/",
            "entry_port": 11080,
            "purity_profile": {
                "mode": "weighted",
                "single_source_factor": 1.8,  # clamped to 1.0
                "consensus_min_sources": 9,   # clamped to 5
                "sources": {"ip-api": {"enabled": True, "weight": 2.5}},
                "fields": {"vpn": {"enabled": False, "weight": 150}},  # clamped to 100
                "hard_caps": {"operator": ""},
            },
        })
        self.assertEqual(line["id"], "jp_1")
        self.assertEqual(line["whitelist"], ["JP", "KR"])
        self.assertNotIn("blacklist", line)
        pp = line["purity_profile"]
        self.assertEqual(pp["single_source_factor"], 1.0)
        self.assertEqual(pp["consensus_min_sources"], 5)
        self.assertEqual(pp["sources"]["ip-api"]["weight"], 2.5)
        self.assertFalse(pp["fields"]["vpn"]["enabled"])
        self.assertEqual(pp["fields"]["vpn"]["weight"], 100)
        self.assertIsNone(pp["hard_caps"]["operator"])

    def test_session_record_rejects_legacy_float_and_prunes_expired(self):
        with tempfile.TemporaryDirectory() as tmp:
            orig_file = panel_config.SESSIONS_FILE
            orig_sessions = dict(panel_config.sessions)
            try:
                panel_config.SESSIONS_FILE = Path(tmp) / "sessions.json"
                panel_config.SESSIONS_FILE.write_text(
                    '{"valid": {"created": 9999999999, "csrf": "tok"}, "legacy": 9999999999, "expired": {"created": 1, "csrf": "old"}}'
                )
                loaded = panel_config.load_sessions()
                self.assertIn("valid", loaded)
                self.assertNotIn("legacy", loaded)
                self.assertNotIn("expired", loaded)
            finally:
                panel_config.SESSIONS_FILE = orig_file
                panel_config.sessions.clear()
                panel_config.sessions.update(orig_sessions)

    def test_templates_parse_and_render_with_none_fields(self):
        env = Environment(
            loader=FileSystemLoader(str(APP_DIR / "templates")),
            autoescape=True,
        )
        # Ensure all templates compile cleanly with Jinja2.
        for tmpl_path in (APP_DIR / "templates").rglob("*.html"):
            rel = str(tmpl_path.relative_to(APP_DIR / "templates")).replace(os.sep, "/")
            env.get_template(rel)

        # Render dashboard with last_exit containing only host (no exit_ip) and latency_ms=None.
        dash = env.get_template("dashboard.html").render(
            prefix="",
            csrf_token="csrf123",
            stats={
                "lines_total": 1, "online": 1, "avg_purity": 80,
                "pool_recent": 5, "pool_size": 10, "pool_top": "JP 5",
                "pool_mtime": "now", "load": [0.1, 0.2, 0.3], "cpus": 2,
                "mem_used_mb": 100, "mem_total_mb": 1000, "mem_avail_mb": 900,
                "disk_used_gb": 1, "disk_total_gb": 10, "disk_free_gb": 9,
                "uptime_days": 1, "uptime_hours": 2,
            },
            lines=[
                {
                    "line": {
                        "id": "jp", "name": "JP", "entry_port": 11080,
                        "whitelist": ["JP"], "residential_only": True,
                        "min_purity": 60, "max_sessions": 150, "kill_switch": True,
                    },
                    "status": "stopped",
                    "current": None,
                    "last_exit": {"host": "old-host"},
                    "exits": [],
                    "attempts": [],
                    "started_at": "",
                }
            ],
        )
        self.assertIn("old-host", dash)
        self.assertIn('name="csrf-token" content="csrf123"', dash)

        # Render pool_table with score=None and seen_ago_min=None.
        tbl = env.get_template("partials/pool_table.html").render(
            rows=[{
                "host": "h'quote", "ip": "1.2.3.4", "country": "JP", "proto": "udp",
                "purity": None, "sessions": 0, "seen_ago_min": None,
                "uptime_h": None, "total_users": None, "score": None,
                "ovpn": {"port": 1194}, "speed_bps": None, "total_traffic": None,
                "log_type": None, "operator": None, "age_h": 1.0,
                "seen_count": 1, "tier": "warm", "health": 50, "probe_ms": None,
                "favorite": False, "manual_block": False, "has_config": True,
            }],
            lines=[{"id": "jp", "name": "JP"}],
            selected_line=None,
        )
        self.assertIn("0.0万", tbl)
        self.assertNotIn("onclick=\"speed('h'quote'", tbl)
        self.assertIn('data-host="h&#39;quote"', tbl)

        # Render lines.html with purity profile controls.
        from app.vgcore import (
            DEFAULT_PURITY_PROFILE,
            PURITY_FIELDS_META,
            PURITY_PRESETS,
            PURITY_SOURCES_META,
        )
        lines_html = env.get_template("lines.html").render(
            prefix="",
            csrf_token="csrf123",
            lines=[{
                "line": lines_config.default_lines()[0],
                "status": "stopped",
                "current": None,
            }],
            purity_sources=PURITY_SOURCES_META,
            purity_fields=PURITY_FIELDS_META,
            purity_presets=PURITY_PRESETS,
            default_purity_profile=DEFAULT_PURITY_PROFILE,
        )
        self.assertIn("纯净度检测与权重", lines_html)
        self.assertIn("pp_src_en_ip-api", lines_html)
        self.assertIn("pp_fld_w_datacenter", lines_html)
        self.assertIn('name="isp_include"', lines_html)
        self.assertIn('name="isp_exclude"', lines_html)


class StagedVerifyTests(unittest.TestCase):
    """Stage1 single-source gate must not spend quota sources."""

    def _line(self):
        return lines_config.normalize_line({
            "whitelist": ["JP"], "residential_only": True, "min_purity": 60,
            "entry_username": "u", "entry_password": "p"})

    def _run(self, line, stage1_attrs, pinned=False):
        from unittest import mock
        from app.panel import singbox_runner
        core = singbox_runner.config.core
        node = {"host": "h", "sessions": 10, "ovpn": {"proto": "udp"}}
        info = {"query": "203.0.113.9", "countryCode": "JP",
                "isp": "Example ISP", "as": "AS64500 Example",
                "proxy": False, "hosting": False, "mobile": False}
        calls = {"scamalytics": 0, "proxycheck": 0, "abuseipdb": 0}

        def counted(name, result):
            def fn(ip):
                calls[name] += 1
                if isinstance(result, Exception):
                    raise result
                return result
            return fn

        fake_run = mock.Mock(returncode=0, stdout="1250000")
        with mock.patch.object(singbox_runner, "curl_entry",
                               return_value=(0, 0.1, "ip=203.0.113.9", 200)), \
             mock.patch.object(core.state, "fetch_json", return_value=info), \
             mock.patch.object(core.state, "IPAPI_IS_KEY", "k"), \
             mock.patch.object(core.state, "SCAMALYTICS",
                               {"user": "u", "key": "k"}), \
             mock.patch.object(core, "attrs_ipapi_is",
                               return_value=stage1_attrs), \
             mock.patch.object(core, "attrs_scamalytics", counted(
                 "scamalytics",
                 {"source": "scamalytics", "fraud": 0, "notes": []})), \
             mock.patch.object(core, "attrs_proxycheck", counted(
                 "proxycheck", RuntimeError("HTTP Error 403: Forbidden"))), \
             mock.patch.object(core, "attrs_abuseipdb", counted(
                 "abuseipdb",
                 RuntimeError("abuseipdb key not configured"))), \
             mock.patch.object(singbox_runner.subprocess, "run",
                               return_value=fake_run):
            verdict = singbox_runner.verify_exit(line, node, pinned=pinned)
        return verdict, calls

    def test_stage1_dirty_rejects_without_quota_sources(self):
        dirty = {"source": "ipapi.is", "datacenter": True, "vpn": False,
                 "proxy": False, "tor": False, "abuser": False,
                 "mobile": False, "crawler": False, "vpn_service": None,
                 "company_type": "hosting"}
        verdict, calls = self._run(self._line(), dirty)
        self.assertIsInstance(verdict, str)
        self.assertIn("not residential", verdict)
        self.assertEqual(calls, {"scamalytics": 0, "proxycheck": 0,
                                 "abuseipdb": 0})

    def test_stage1_clean_then_quota_sources_and_failure_notes(self):
        clean = {"source": "ipapi.is", "datacenter": False, "vpn": False,
                 "proxy": False, "tor": False, "abuser": False,
                 "mobile": False, "crawler": False, "vpn_service": None,
                 "company_type": "isp"}
        verdict, calls = self._run(self._line(), clean)
        self.assertIsInstance(verdict, dict)
        self.assertEqual(calls["scamalytics"], 1)
        self.assertEqual(calls["proxycheck"], 1)
        self.assertIn("ipapi.is", verdict["purity_used_sources"])
        self.assertIn("scamalytics", verdict["purity_used_sources"])
        self.assertNotIn("proxycheck", verdict["purity_used_sources"])
        self.assertTrue(any("proxycheck unavailable" in f and "403" in f
                            for f in verdict["purity_source_failures"]))

    def test_pinned_dirty_reports_and_still_uses_all_sources(self):
        dirty = {"source": "ipapi.is", "datacenter": True, "vpn": True,
                 "proxy": False, "tor": False, "abuser": False,
                 "mobile": False, "crawler": False, "vpn_service": None,
                 "company_type": "hosting"}
        verdict, calls = self._run(self._line(), dirty, pinned=True)
        self.assertIsInstance(verdict, dict)
        self.assertEqual(calls["scamalytics"], 1)
        self.assertTrue(any("not enforced" in d
                            for d in verdict["deductions"]))


if __name__ == "__main__":
    unittest.main()


class IspFilterTests(unittest.TestCase):
    def test_normalize_line_isp_fields_default_empty(self):
        line = lines_config.normalize_line({"whitelist": ["US"]})
        self.assertEqual((line["isp_include"], line["isp_exclude"]), ("", ""))
        line = lines_config.normalize_line({
            "whitelist": ["US"], "isp_include": " Ziply,AS20055 ",
            "isp_exclude": "bbtec,AS17676"})
        self.assertEqual(line["isp_include"], "Ziply,AS20055")
        self.assertEqual(line["isp_exclude"], "bbtec,AS17676")
        for d in lines_config.default_lines():
            self.assertEqual((d["isp_include"], d["isp_exclude"]), ("", ""))

    def test_verify_exit_isp_blocks_auto_but_pin_only_reports(self):
        from unittest import mock
        from app.panel import singbox_runner
        line = lines_config.normalize_line({
            "whitelist": ["JP"], "residential_only": False,
            "min_purity": 0, "isp_exclude": "bbtec,AS17676",
            "entry_username": "u", "entry_password": "p",
            "purity_profile": {"sources": {
                k: {"enabled": k == "ip-api", "weight": 1.0}
                for k in ("ip-api", "scamalytics", "proxycheck",
                          "ipapi.is", "abuseipdb")}},
        })
        node = {"host": "h", "sessions": 10, "ovpn": {"proto": "udp"}}
        info = {"query": "203.0.113.9", "countryCode": "JP",
                "isp": "SoftBank BBTEC", "as": "AS17676 SoftBank Corp.",
                "proxy": False, "hosting": False, "mobile": False}
        fake_run = mock.Mock(returncode=0, stdout="1250000")
        with mock.patch.object(singbox_runner, "curl_entry",
                               return_value=(0, 0.1, "ip=203.0.113.9", 200)), \
             mock.patch.object(singbox_runner.config.core.state,
                               "fetch_json", return_value=info), \
             mock.patch.object(singbox_runner.subprocess, "run",
                               return_value=fake_run):
            verdict = singbox_runner.verify_exit(line, node)
            self.assertIsInstance(verdict, str)
            self.assertIn("isp/as excluded", verdict)
            pinned = singbox_runner.verify_exit(line, node, pinned=True)
            self.assertIsInstance(pinned, dict)
            self.assertTrue(any("not enforced" in d and "isp/as" in d
                                for d in pinned["deductions"]))
            line["isp_exclude"] = ""
            line["isp_include"] = "ziply"
            verdict = singbox_runner.verify_exit(line, node)
            self.assertIn("not in include", verdict)


class PinnedProtoTests(unittest.TestCase):
    def test_normalize_line_keeps_pinned_proto_and_clears_without_host(self):
        line = lines_config.normalize_line(
            {"whitelist": ["US"], "pinned_host": "vpn.example", "pinned_proto": "TCP"}
        )
        self.assertEqual(line["pinned_host"], "vpn.example")
        self.assertEqual(line["pinned_proto"], "tcp")
        line = lines_config.normalize_line(
            {"whitelist": ["US"], "pinned_host": "", "pinned_proto": "tcp"}
        )
        self.assertEqual(line["pinned_proto"], "")

    def test_normalize_line_preserves_existing_pin_on_form_save(self):
        existing = lines_config.normalize_line(
            {"id": "us", "whitelist": ["US"], "pinned_host": "h", "pinned_proto": "udp"}
        )
        line = lines_config.normalize_line({"whitelist": ["US"]}, existing=existing)
        self.assertEqual((line["pinned_host"], line["pinned_proto"]), ("h", "udp"))


class CollectLogTests(unittest.TestCase):
    def test_log_collect_includes_new_rejected_and_total(self):
        from unittest import mock
        from app.panel import workers
        panel_config.core.state.set_last_fetch({
            "direct": {"count": 98, "ms": 500, "error": None},
            "_merged": 339, "_new": 23,
            "_coarse_rejected": 5, "_coarse_rejected_new": 4,
            "_coarse_deleted_old": 1, "_pool_total": 4055,
        })
        with mock.patch.object(panel_config, "log_event") as log:
            workers.log_collect()
        log.assert_called_once_with(
            "采集",
            "direct 98个/500ms · 合并 339 · 新增 23"
            " · 粗筛拒入 4 · 删存量 1 · 池子总数 4055",
        )

class CollectIntervalsSettingsTests(unittest.TestCase):
    def test_settings_save_normalizes_collect_intervals(self):
        from unittest import mock
        from app.routes import settings_api
        orig = dict(panel_config.SETTINGS)
        try:
            with mock.patch.object(panel_config, "save_settings") as save:
                # save_settings also apply_settings(); emulate apply only
                save.side_effect = panel_config.apply_settings
                code, _ = settings_api.apply_settings_update({
                    "collect_intervals": {
                        "vg.zro.qzz.io": 5,
                        "vg.nxova.de5.net": 60,
                        "direct": "",
                        "mirror-data": "bad",
                        "fetch-proxy": 99999,
                    },
                })
            self.assertEqual(code, 200)
            self.assertEqual(
                panel_config.SETTINGS["collect_intervals"],
                {"vg.zro.qzz.io": 5, "vg.nxova.de5.net": 60,
                 "fetch-proxy": 1440},
            )
            self.assertEqual(
                panel_config.core.state.COLLECT_INTERVALS,
                panel_config.SETTINGS["collect_intervals"],
            )
        finally:
            panel_config.SETTINGS.clear()
            panel_config.SETTINGS.update(orig)
            panel_config.apply_settings()

    def test_settings_template_renders_per_source_interval_rows(self):
        env = Environment(
            loader=FileSystemLoader(str(APP_DIR / "templates")),
            autoescape=True,
        )
        st = panel_config.mask_settings(panel_config.default_settings())
        html = env.get_template("settings.html").render(
            prefix="", csrf_token="t", st=st,
            collect_sources=[
                {"label": "direct", "minutes": ""},
                {"label": "vg.nxova.de5.net", "minutes": 60},
            ],
        )
        self.assertIn('data-ci="direct"', html)
        self.assertIn('data-ci="vg.nxova.de5.net"', html)
        self.assertIn('value="60"', html)



class HealthSwitchTests(unittest.TestCase):
    """Warm-exit failover must not ping-pong between dead exits."""

    def _setup(self, curl_side_effect, mode="auto", exits=None,
               probe_ms=None):
        from unittest import mock
        from app.panel import workers

        if exits is None:
            exits = [
                {"ep": "ep0", "host": "vpn121045718",
                 "exit_ip": "124.57.193.31", "proto": "udp"},
                {"ep": "ep1", "host": "vpn103963009",
                 "exit_ip": "119.195.245.203", "proto": "udp"},
            ]
        # Pre-switch probe results by host; default: every warm exit alive.
        if probe_ms is None:
            probe_ms = {e["host"]: 42 for e in exits}
        proc = mock.Mock()
        proc.poll.return_value = None
        workers.runtime.runtime["kr"] = {
            "status": "ready", "proc": proc, "current": exits[0],
            "exits": exits, "fails": 0,
        }
        line = {
            "id": "kr", "name": "KR 线", "enabled": True, "mode": mode,
            "whitelist": ["KR"], "auto_switch": True, "kill_switch": True,
            "lease_seconds": 3600, "pinned_host": "",
        }
        patches = [
            mock.patch.object(workers.runtime, "curl_entry",
                              side_effect=curl_side_effect),
            mock.patch.object(workers.runtime, "flip"),
            mock.patch.object(workers.runtime, "prepare_line",
                              return_value=(200, {})),
            mock.patch.object(workers.config, "log_event"),
            mock.patch.object(workers.config.core, "record_dial_fail"),
            mock.patch.object(
                workers.config.core, "get_ovpn_map",
                side_effect=lambda keys: {
                    (h, p): {"host": h, "port": 1194, "proto": p}
                    for h, p in keys
                },
            ),
            mock.patch.object(
                workers.config.core, "probe_endpoint",
                side_effect=lambda node: probe_ms.get(node["host"]),
            ),
            mock.patch.object(workers.config.core, "update_node"),
        ]
        mocks = [p.start() for p in patches]
        self.addCleanup(lambda: [p.stop() for p in patches])
        self.addCleanup(workers.runtime.runtime.pop, "kr", None)
        return workers, line, mocks

    def test_all_warm_dead_triggers_reprepare_not_pingpong(self):
        fail = (97, 0, "", 0)
        workers, line, (curl, flip, prepare, log, _dial, _ovpn, _probe, _upd) = self._setup(
            [fail, fail, fail, fail]
        )
        for _ in range(4):
            workers._health_line(line)
        # ep0 dead -> flip ep1; ep1 dead -> block, never back to ep0.
        self.assertEqual(
            [c.args[1] for c in flip.call_args_list], ["ep1", "block"]
        )
        rt = workers.runtime.runtime["kr"]
        self.assertEqual(rt["status"], "failed")
        self.assertEqual(rt["dead_eps"], ["ep0", "ep1"])
        self.assertTrue(
            any("热备全部失效，重新筛选" in c.args[1]
                for c in log.call_args_list)
        )
        # Next tick: auto branch re-prepares (existing backoff path).
        workers._health_line(line)
        prepare.assert_called_once()

    def test_one_warm_dead_switches_to_live_without_reprepare(self):
        fail = (97, 0, "", 0)
        ok = (0, 0, "ip=119.195.245.203\n", 200)
        workers, line, (curl, flip, prepare, log, _dial, _ovpn, _probe, _upd) = self._setup(
            [fail, fail, ok, ok]
        )
        for _ in range(4):
            workers._health_line(line)
        self.assertEqual([c.args[1] for c in flip.call_args_list], ["ep1"])
        rt = workers.runtime.runtime["kr"]
        self.assertEqual(rt["status"], "ready")
        self.assertEqual(rt["current"]["ep"], "ep1")
        self.assertEqual(rt["fails"], 0)
        prepare.assert_not_called()
        self.assertTrue(
            any("自动切热备" in c.args[1] and "测活 42ms" in c.args[1]
                for c in log.call_args_list)
        )

    def test_manual_line_all_dead_killswitches_without_reprepare(self):
        fail = (97, 0, "", 0)
        workers, line, (curl, flip, prepare, log, _dial, _ovpn, _probe, _upd) = self._setup(
            [fail, fail, fail, fail], mode="manual"
        )
        workers.runtime.runtime["kr"]["lease_until"] = 9999999999
        for _ in range(4):
            workers._health_line(line)
        self.assertEqual(
            [c.args[1] for c in flip.call_args_list], ["ep1", "block"]
        )
        self.assertEqual(workers.runtime.runtime["kr"]["status"], "killswitch")
        prepare.assert_not_called()

    def test_pre_switch_probe_skips_dead_warm_exit(self):
        # ep0 (current) health-dead; warm ep1 probe-dead, ep2 probe-ok:
        # flip must land on ep2 only, never ep1, and probe results are
        # written back to the pool.
        fail = (97, 0, "", 0)
        exits = [
            {"ep": "ep0", "host": "vpn0", "exit_ip": "1.1.1.1",
             "proto": "udp"},
            {"ep": "ep1", "host": "vpn1", "exit_ip": "2.2.2.2",
             "proto": "udp"},
            {"ep": "ep2", "host": "vpn2", "exit_ip": "3.3.3.3",
             "proto": "tcp"},
        ]
        workers, line, (curl, flip, prepare, log, _dial, _ovpn, probe,
                        upd) = self._setup(
            [fail, fail], exits=exits,
            probe_ms={"vpn1": None, "vpn2": 123},
        )
        workers._health_line(line)
        workers._health_line(line)
        self.assertEqual([c.args[1] for c in flip.call_args_list], ["ep2"])
        rt = workers.runtime.runtime["kr"]
        self.assertEqual(rt["status"], "ready")
        self.assertEqual(rt["current"]["ep"], "ep2")
        self.assertEqual(rt["dead_eps"], ["ep0", "ep1"])
        prepare.assert_not_called()
        self.assertTrue(
            any("切热备 vpn2" in c.args[1] and "测活 123ms" in c.args[1]
                for c in log.call_args_list)
        )
        written = {c.args[0]: c.kwargs["probe_ms"]
                   for c in upd.call_args_list}
        self.assertEqual(written, {"vpn1": None, "vpn2": 123})

    def test_pre_switch_probe_all_dead_reprepares_without_flip(self):
        # Warm exit probe-dead: no flip onto it at all; straight to
        # block + failed so the next tick re-prepares with backoff.
        fail = (97, 0, "", 0)
        workers, line, (curl, flip, prepare, log, _dial, _ovpn, probe,
                        upd) = self._setup(
            [fail, fail], probe_ms={"vpn103963009": None},
        )
        workers._health_line(line)
        workers._health_line(line)
        self.assertEqual([c.args[1] for c in flip.call_args_list], ["block"])
        rt = workers.runtime.runtime["kr"]
        self.assertEqual(rt["status"], "failed")
        self.assertEqual(rt["dead_eps"], ["ep0", "ep1"])
        self.assertTrue(
            any("热备测活全不过，重新筛选" in c.args[1]
                for c in log.call_args_list)
        )
        workers._health_line(line)
        prepare.assert_called_once()
