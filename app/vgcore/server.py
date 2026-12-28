"""Standalone HTTP server, XSS-safe dashboard, collector loop, and self-test."""

import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import threading
import time
import urllib.parse

from . import state
from .ovpn import make_config, make_config_multi, parse_ovpn
from .pool_store import collect_once, load_pool, merge_pool, pool_summary
from .purity import purity, score_exit
from .ranking import rank
from .runner import do_prepare, do_switch, lease_watchdog, lock, runtime_state, stop_current

_MAX_BODY_BYTES = 1024 * 1024
_DASHBOARD_TEMPLATE = Path(__file__).resolve().parent.parent / "templates" / "standalone_dashboard.html"


def render_dashboard():
    return _DASHBOARD_TEMPLATE.read_text(encoding="utf-8")


def collector():
    while True:
        try:
            collect_once()
        except Exception:
            pass
        time.sleep(state.COLLECT_INTERVAL)


class Handler(BaseHTTPRequestHandler):
    def _security_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self._security_headers()
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authed(self):
        if not state.TOKEN:
            return True
        header = self.headers.get("Authorization") or ""
        return hmac.compare_digest(header, f"Bearer {state.TOKEN}")

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path in ("/", "/index.html"):
            body = render_dashboard().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self._security_headers()
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if not self._authed():
            return self._send(401, {"error": "unauthorized"})
        if path == "/pool":
            return self._send(200, pool_summary())
        if path == "/pool/detail":
            pool = load_pool()
            now = time.time()
            rows = sorted(
                pool.values(),
                key=lambda e: (
                    -(e.get("purity") if e.get("purity") is not None else -1),
                    e.get("sessions", 999),
                ),
            )
            for e in rows:
                e["age_h"] = round((now - e["first_seen"]) / 3600, 1)
                e["seen_ago_min"] = round((now - e["last_seen"]) / 60, 1)
            return self._send(200, {"summary": pool_summary(pool), "rows": rows[:100]})
        if path == "/status":
            proc = runtime_state["proc"]
            alive = bool(proc and proc.poll() is None)
            return self._send(
                200,
                {
                    "ready": alive and time.time() < runtime_state["lease_until"],
                    "current": runtime_state["current"],
                    "exits": runtime_state.get("exits") or [],
                    "lease_until": runtime_state["lease_until"],
                },
            )
        self._send(404, {"error": "not found"})

    def do_POST(self):
        path = urllib.parse.urlsplit(self.path).path
        if not self._authed():
            return self._send(401, {"error": "unauthorized"})
        length = state.toint(self.headers.get("Content-Length", 0), -1)
        if length < 0 or length > _MAX_BODY_BYTES:
            return self._send(400, {"error": "invalid content-length"})
        try:
            req = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(req, dict):
                return self._send(400, {"error": "json object expected"})
        except Exception:
            return self._send(400, {"error": "bad json"})
        if path == "/prepare":
            try:
                code, obj = do_prepare(req)
            except Exception as e:
                code, obj = 500, {"ready": False, "error": f"{type(e).__name__}: {e}"}
            return self._send(code, obj)
        if path == "/switch":
            try:
                code, obj = do_switch(req)
            except Exception as e:
                code, obj = 500, {"ready": False, "error": f"{type(e).__name__}: {e}"}
            return self._send(code, obj)
        if path == "/release":
            with lock:
                stop_current()
            return self._send(200, {"released": True})
        self._send(404, {"error": "not found"})

    def log_message(self, *a):
        pass


def self_test():
    assert purity({"proxy": False, "hosting": False, "mobile": False})[0] == 100
    assert purity({"proxy": True, "hosting": True})[0] == 20
    assert purity({"mobile": True})[0] == 100
    node = {
        "host": "h",
        "ip": "1.2.3.4",
        "score": 1,
        "ping": 10,
        "country": "JP",
        "sessions": 5,
        "ovpn": {
            "host": "1.2.3.4",
            "port": 1194,
            "proto": "udp",
            "cipher": "AES-128-CBC",
            "auth": "SHA1",
            "ca": "CA",
            "cert": "",
            "key": "",
        },
    }
    cfg = make_config(node)
    ep = cfg["endpoints"][0]
    assert ep["system"] is False and ep["data_ciphers"] == ["AES-128-CBC"]
    assert cfg["route"] == {"final": "vpngate"}
    assert cfg["inbounds"][0]["listen"] == "127.0.0.1"
    tcp = json.loads(json.dumps(node))
    tcp["ovpn"]["proto"] = "tcp"
    tcp["sessions"] = 1
    ranked = rank([tcp, node], {"countries": ["JP"]}, {})
    assert ranked[0]["ovpn"]["proto"] == "udp"
    o = parse_ovpn(
        "remote 5.6.7.8 443\nproto tcp\ncipher AES-128-CBC\nauth SHA1\n<ca>\nX\n</ca>\n"
    )
    assert o["port"] == 443 and o["proto"] == "tcp" and o["ca"] == "X"
    pool = merge_pool({}, [node], now=1000)
    pool = merge_pool(pool, [node], now=2000)
    e = pool["h|udp"]
    assert e["seen_count"] == 2 and e["first_seen"] == 1000
    e["purity"] = 100
    dirty = json.loads(json.dumps(node))
    dirty["host"] = "d"
    dirty["sessions"] = 1
    # Pass explicit now matching the observed snapshot timestamp.
    ranked = rank([dirty, node], {"countries": ["JP"]}, pool, now=2100)
    assert ranked[0]["host"] == "h"
    multi = make_config_multi([node, dirty])
    assert [ep["tag"] for ep in multi["endpoints"]] == ["ep0", "ep1"]
    assert multi["outbounds"][0]["type"] == "selector"
    assert multi["route"] == {"final": "exit"}
    sc, notes = score_exit([{"source": "ip-api", "proxy": False, "hosting": False, "mobile": True}])
    assert sc == 100 and notes
    print("self-test OK")


def serve():
    if state.API_BIND not in ("127.0.0.1", "::1") and not state.TOKEN:
        sys.exit("refusing non-loopback API bind without PREPARE_TOKEN")
    threading.Thread(target=lease_watchdog, daemon=True).start()
    threading.Thread(target=collector, daemon=True).start()
    print(
        f"prepare API on {state.API_BIND}:{state.API_PORT}, proxy 127.0.0.1:{state.PROXY_PORT}"
    )
    ThreadingHTTPServer((state.API_BIND, state.API_PORT), Handler).serve_forever()
