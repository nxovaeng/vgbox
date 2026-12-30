"""Node pool API endpoints (summary, refresh, probe, favorite, block, speedtest)."""

from concurrent.futures import ThreadPoolExecutor
import time

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from ..pool_groups import line_scope, resolve_group, session_ceiling

from ..panel import auth, config, lines_config, runtime, workers


def register(router: APIRouter):
    @router.get("/api/pool")
    def api_pool(request: Request):
        if (r := auth.guard(request)):
            return r
        return config.core.pool_summary()

    @router.post("/api/pool/refresh")
    def api_pool_refresh(request: Request):
        if (r := auth.guard(request)):
            return r
        workers.refresh_pool()
        return {"ok": True, "pool": config.core.pool_summary()}

    @router.post("/api/pool/probe-batch")
    async def api_pool_probe_batch(request: Request):
        if (r := auth.guard(request)):
            return r
        body = await config.read_json_object(request)
        if body is None:
            return JSONResponse({"error": "bad json"}, status_code=400)
        lines = lines_config.load_lines()
        line_id = str(body.get("line_id") or "")
        if line_id and line_id != "all" and not any(
            l.get("id") == line_id for l in lines
        ):
            return JSONResponse({"error": "no such line"}, status_code=400)
        selected_line = resolve_group(lines, line_id)
        scope = line_scope(selected_line)
        min_purity_raw = str(body.get("min_purity") or "")
        rows, total, _ = config.core.query_pool(
            country=str(body.get("country") or ""),
            min_purity=config.core.toint(min_purity_raw, -1)
            if min_purity_raw != ""
            else -1,
            seen_max=str(body.get("seen_max") or ""),
            sess_min=str(body.get("sess_min") or ""),
            score_min=str(body.get("score_min") or ""),
            score_max=str(body.get("score_max") or ""),
            proto=str(body.get("proto") or ""),
            seen_min=str(body.get("seen_min") or ""),
            flag=str(body.get("flag") or ""),
            page=1,
            per_page=200,
            countries=scope["countries"],
            protocols=scope["protocols"],
            search=str(body.get("q") or ""),
            sort=str(body.get("sort") or "probe"),
            sess_max=session_ceiling(selected_line, body.get("sess_max") or ""),
        )
        targets = [e for e in rows if e.get("has_config") and not e.get("manual_block")]
        ovpn_map = config.core.get_ovpn_map(
            [(e["host"], e["proto"]) for e in targets]
        )
        targets = [e for e in targets if (e["host"], e["proto"]) in ovpn_map]

        def one(e):
            return e, config.core.probe_endpoint(
                {"host": e["host"], "ip": e.get("ip"),
                 "ovpn": ovpn_map[(e["host"], e["proto"])]}
            )

        alive = 0
        with ThreadPoolExecutor(max_workers=32) as ex:
            for e, ms in ex.map(one, targets):
                config.core.update_node(
                    e["host"], e.get("proto"), probe_ms=ms, probe_at=time.time()
                )
                alive += 1 if ms is not None else 0
        config.log_event("节点池", f"批量测活 {len(targets)} 个，存活 {alive}")
        return {"ok": True, "probed": len(targets), "alive": alive, "matched": total}

    @router.post("/api/pool/{host}/probe")
    async def api_pool_probe(request: Request, host: str):
        if (r := auth.guard(request)):
            return r
        body = await config.read_json_object(request) or {}
        proto = body.get("proto")
        node = lines_config.pool_node(host, proto)
        if not node:
            return JSONResponse({"error": "节点不在池中或无配置"}, status_code=404)
        ms = config.core.probe_endpoint(node)
        config.core.update_node(
            host, node["ovpn"].get("proto"), probe_ms=ms, probe_at=time.time()
        )
        return {"ok": ms is not None, "host": host, "probe_ms": ms}

    @router.post("/api/pool/{host}/favorite")
    async def api_pool_favorite(request: Request, host: str):
        if (r := auth.guard(request)):
            return r
        body = await config.read_json_object(request)
        if body is None:
            return JSONResponse({"error": "bad json"}, status_code=400)
        e = config.core.update_node(
            host, body.get("proto"), favorite=bool(body.get("value", True))
        )
        if not e:
            return JSONResponse({"error": "节点不在池中"}, status_code=404)
        return {"ok": True, "host": host, "favorite": bool(e.get("favorite"))}

    @router.post("/api/pool/{host}/block")
    async def api_pool_block(request: Request, host: str):
        if (r := auth.guard(request)):
            return r
        body = await config.read_json_object(request)
        if body is None:
            return JSONResponse({"error": "bad json"}, status_code=400)
        e = config.core.update_node(
            host, body.get("proto"), manual_block=bool(body.get("value", True))
        )
        if not e:
            return JSONResponse({"error": "节点不在池中"}, status_code=404)
        config.log_event(
            "节点池", f"{'拉黑' if e.get('manual_block') else '解除拉黑'} {host}"
        )
        return {
            "ok": True,
            "host": host,
            "manual_block": bool(e.get("manual_block")),
        }

    @router.post("/api/pool/{host}/speedtest")
    def api_speedtest(request: Request, host: str):
        if (r := auth.guard(request)):
            return r
        code, obj = runtime.speedtest_node(host)
        return JSONResponse(obj, status_code=code)
