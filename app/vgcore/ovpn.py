"""OpenVPN config parsing, sing-box config builders, and Clash API client."""

import base64
import json
import re
import urllib.parse
import urllib.request

from . import state


def parse_ovpn(cfg):
    def block(name):
        m = re.search(rf"<{name}>(.*?)</{name}>", cfg, re.S)
        return m.group(1).strip() if m else ""

    remote = re.search(r"^\s*remote\s+(\S+)\s+(\d+)", cfg, re.M)
    if not remote:
        raise ValueError("no remote")
    proto = re.search(r"^\s*proto\s+(\w+)", cfg, re.M)
    cipher = re.search(r"^\s*cipher\s+(\S+)", cfg, re.M)
    auth = re.search(r"^\s*auth\s+(\S+)", cfg, re.M)
    return {
        "host": remote.group(1),
        "port": int(remote.group(2)),
        "proto": proto.group(1).lower() if proto else "udp",
        "cipher": cipher.group(1) if cipher else "AES-128-CBC",
        "auth": auth.group(1) if auth else "SHA1",
        "ca": block("ca"),
        "cert": block("cert"),
        "key": block("key"),
    }


def _resolve_ovpn(node):
    o = node["ovpn"]
    if not o.get("ca") and node.get("mirror_config_sha"):
        sha = urllib.parse.quote(str(node["mirror_config_sha"]), safe="")
        desc = state.fetch_json(state.MIRROR_CONFIG_URL.format(sha), timeout=20)
        cfg = base64.b64decode(desc["openvpn_config_base64"]).decode(errors="ignore")
        o = parse_ovpn(cfg)
        node["ovpn"] = o
    return o


def build_endpoint(node, tag="vpngate"):
    o = _resolve_ovpn(node)
    tls = {
        "certificate": [o["ca"]],
        "certificate_profile": "insecure",
        "remote_certificate_tls": "none",
    }
    if o.get("cert") and o.get("key"):
        tls["client_certificate"] = [o["cert"]]
        tls["client_key"] = [o["key"]]
    return {
        "type": "openvpn-client",
        "tag": tag,
        "system": False,
        "server": o["host"],
        "server_port": o["port"],
        "network": "tcp" if str(o["proto"]).lower().startswith("tcp") else "udp",
        "username": "vpn",
        "password": "vpn",
        "data_ciphers": [o["cipher"]],
        "data_ciphers_fallback": o["cipher"],
        "auth": o["auth"],
        "tls": tls,
    }


def make_config(node, proxy_port=None):
    port = state.PROXY_PORT if proxy_port is None else proxy_port
    return {
        "log": {"level": "info", "timestamp": True},
        "dns": {
            "servers": [
                {
                    "type": "udp",
                    "tag": "dns-tunnel",
                    "server": "1.1.1.1",
                    "detour": "vpngate",
                }
            ],
            "final": "dns-tunnel",
            "strategy": "ipv4_only",
        },
        "inbounds": [
            {
                "type": "mixed",
                "tag": "in",
                "listen": "127.0.0.1",
                "listen_port": port,
            }
        ],
        "endpoints": [build_endpoint(node, tag="vpngate")],
        "route": {"final": "vpngate"},
    }


def make_config_multi(nodes, proxy_port=None):
    """One sing-box with N OpenVPN endpoints behind a selector."""
    port = state.PROXY_PORT if proxy_port is None else proxy_port
    endpoints, tags = [], []
    for i, node in enumerate(nodes):
        tag = f"ep{i}"
        endpoints.append(build_endpoint(node, tag=tag))
        tags.append(tag)
    return {
        "log": {"level": "info", "timestamp": True},
        "dns": {
            "servers": [
                {
                    "type": "udp",
                    "tag": "dns-tunnel",
                    "server": "1.1.1.1",
                    "detour": "exit",
                }
            ],
            "final": "dns-tunnel",
            "strategy": "ipv4_only",
        },
        "inbounds": [
            {
                "type": "mixed",
                "tag": "in",
                "listen": "127.0.0.1",
                "listen_port": port,
            }
        ],
        "endpoints": endpoints,
        "outbounds": [
            {
                "type": "selector",
                "tag": "exit",
                "outbounds": tags,
                "default": tags[0],
                "interrupt_exist_connections": True,
            }
        ],
        "route": {"final": "exit"},
        "experimental": {
            "clash_api": {
                "external_controller": f"127.0.0.1:{state.CLASH_PORT}",
                "secret": state.TOKEN,
            }
        },
    }


def clash(method, path, obj=None, port=None, secret=None, timeout=5):
    clash_port = state.CLASH_PORT if port is None else port
    token = state.TOKEN if secret is None else secret
    req = urllib.request.Request(
        f"http://127.0.0.1:{clash_port}{path}",
        data=json.dumps(obj).encode() if obj is not None else None,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status


def switch_selector(tag):
    clash("PUT", "/proxies/exit", {"name": tag})
