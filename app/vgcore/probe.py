"""Lightweight endpoint reachability probing (TCP connect / UDP OpenVPN reset)."""

from concurrent.futures import ThreadPoolExecutor
import os
import socket
import time

from . import state
from .pool_store import get_ovpn_map


def probe_endpoint(node, timeout=2.5):
    """Cheap reachability pre-probe before tunnel/speed test.

    TCP: connect. UDP: OpenVPN hard-reset client packet, wait for reply.
    """
    o = node.get("ovpn") or {}
    host, port = o.get("host") or node.get("ip"), o.get("port")
    if not host or not port:
        return None
    t0 = time.time()
    try:
        if str(o.get("proto", "")).lower().startswith("udp"):
            pkt = bytes([0x38]) + os.urandom(8) + b"\x00" + b"\x00\x00\x00\x00"
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sk:
                sk.settimeout(timeout)
                sk.sendto(pkt, (host, int(port)))
                data, _ = sk.recvfrom(2048)
            if not data:
                return None
        else:
            with socket.create_connection((host, int(port)), timeout=timeout):
                pass
        return round((time.time() - t0) * 1000)
    except Exception:
        return None


def preprobe(nodes, workers=16):
    """Reachable first (stable order), unreachable sink; fail-open."""
    if not nodes:
        return nodes
    with ThreadPoolExecutor(max_workers=workers) as ex:
        ms = list(ex.map(probe_endpoint, nodes))
    for n, m in zip(nodes, ms):
        n["probe_ms"] = m
    ok = [n for n in nodes if n["probe_ms"] is not None]
    if not ok:
        return nodes
    return ok + [n for n in nodes if n["probe_ms"] is None]


def probe_sweep(pool, countries=None):
    """Probe recent entries per whitelist country and update probe_ms/probe_at."""
    now = time.time()
    scope = state.POOL_COUNTRIES if countries is None else countries
    targets = []
    for country in scope or []:
        cc = country.upper()
        group = [
            e
            for e in pool.values()
            if (e.get("country") or "").upper() == cc
            and now - e["last_seen"] < 2 * 3600
        ]
        # New/unprobed first so a large backlog does not starve fresh arrivals.
        group.sort(
            key=lambda e: (
                0 if not e.get("probe_at") else 1,
                -e.get("first_seen", 0),
                0 if 30 <= (e.get("sessions") or 0) <= 150 else 1,
                -(e.get("score") or 0),
            )
        )
        targets += group[:80]
    if not targets:
        return 0
    # Pool entries are light (no ovpn blob); load configs for the
    # <=80/country probe targets only, drop entries without one.
    ovpn_map = get_ovpn_map([(e["host"], e["proto"]) for e in targets])
    targets = [e for e in targets if (e["host"], e["proto"]) in ovpn_map]
    if not targets:
        return 0

    def one(entry):
        return entry, probe_endpoint(
            {"host": entry["host"], "ip": entry.get("ip"),
             "ovpn": ovpn_map[(entry["host"], entry["proto"])]}
        )

    alive = 0
    with ThreadPoolExecutor(max_workers=32) as ex:
        for entry, ms in ex.map(one, targets):
            entry["probe_ms"] = ms
            entry["probe_at"] = time.time()
            if ms is not None:
                alive += 1
    return alive
