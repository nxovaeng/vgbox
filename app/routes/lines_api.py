"""Line configuration and lifecycle API endpoints."""

import threading

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from ..panel import auth, config, lines_config, runtime


def register(router: APIRouter):
    @router.get("/api/lines")
    def api_lines(request: Request):
        if (r := auth.guard(request)):
            return r
        return {
            "lines": [runtime.line_status(l) for l in lines_config.load_lines()],
            "pool": config.core.pool_summary(),
        }

    @router.post("/api/lines")
    async def api_line_save(request: Request):
        if (r := auth.guard(request)):
            return r
        raw = await config.read_json_object(request)
        if raw is None:
            return JSONResponse({"error": "bad json"}, status_code=400)
        lines = lines_config.load_lines()
        existing = next((l for l in lines if l["id"] == raw.get("id")), None)
        try:
            line = lines_config.normalize_line(raw, existing)
        except ValueError as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        if not 1024 <= line["entry_port"] <= 56000:
            return JSONResponse(
                {"error": "entry_port must be 1024-56000"}, status_code=400
            )
        ports = {l["entry_port"] for l in lines if l["id"] != line["id"]}
        ports |= {lines_config.clash_port(l) for l in lines if l["id"] != line["id"]}
        if line["entry_port"] in ports or lines_config.clash_port(line) in ports:
            return JSONResponse(
                {"error": "entry_port already used by another line"}, status_code=409
            )
        if existing:
            lines[lines.index(existing)] = line
        else:
            lines.append(line)
        lines_config.save_lines(lines)
        with runtime.lock:
            rt = runtime.runtime.get(line["id"]) or {}
            alive = bool(rt.get("proc") and rt["proc"].poll() is None)
        if alive:
            runtime.stop_line(line["id"])
            with runtime.lock:
                runtime.runtime[line["id"]] = {
                    "status": "stopped",
                    "attempts": [
                        {"host": "-", "result": "配置已变更，已停止，重新挑 IP 生效"}
                    ],
                }
        return {
            "ok": True,
            "line": {
                **line,
                "entry_password": "",
                "entry_password_set": bool(line.get("entry_password")),
            },
        }

    @router.post("/api/lines/prepare-all")
    def api_prepare_all(request: Request):
        if (r := auth.guard(request)):
            return r

        def run():
            for line in lines_config.load_lines():
                if line["enabled"]:
                    try:
                        if line.get("pinned_host"):
                            lines_config.set_pinned(line["id"], "")
                            line = lines_config.get_line(line["id"])
                        if line:
                            runtime.prepare_line(line)
                    except Exception:
                        pass

        threading.Thread(target=run, daemon=True).start()
        return {"ok": True, "started": True}

    @router.post("/api/lines/{line_id}/delete")
    def api_line_delete(request: Request, line_id: str):
        if (r := auth.guard(request)):
            return r
        runtime.stop_line(line_id)
        runtime._save_last_exit(line_id, None)
        lines_config.save_lines(
            [l for l in lines_config.load_lines() if l["id"] != line_id]
        )
        return {"ok": True}

    @router.post("/api/lines/{line_id}/prepare")
    def api_prepare(request: Request, line_id: str):
        if (r := auth.guard(request)):
            return r
        line = lines_config.get_line(line_id)
        if not line:
            return JSONResponse({"error": "no such line"}, status_code=404)
        if line.get("pinned_host"):
            lines_config.set_pinned(line_id, "")
            line = lines_config.get_line(line_id)
        code, obj = runtime.prepare_line(line)
        return JSONResponse(obj, status_code=code)

    @router.post("/api/lines/{line_id}/pin")
    async def api_pin(request: Request, line_id: str):
        if (r := auth.guard(request)):
            return r
        line = lines_config.get_line(line_id)
        if not line:
            return JSONResponse({"error": "no such line"}, status_code=404)
        body = await config.read_json_object(request)
        if body is None:
            return JSONResponse({"error": "bad json"}, status_code=400)
        node = lines_config.pool_node(str(body.get("host") or ""), body.get("proto"))
        if not node:
            return JSONResponse({"error": "节点不在池中或无配置"}, status_code=404)
        if node["country"].upper() not in line["whitelist"]:
            return JSONResponse(
                {"error": f"节点国家 {node['country']} 不在该线路白名单"},
                status_code=400,
            )
        lines_config.set_pinned(line_id, node["host"], node.get("proto") or node["ovpn"].get("proto") or "")
        code, obj = runtime.prepare_line(lines_config.get_line(line_id), pinned_node=node)
        return JSONResponse(obj, status_code=code)

    @router.post("/api/lines/{line_id}/unpin")
    def api_unpin(request: Request, line_id: str):
        if (r := auth.guard(request)):
            return r
        line = lines_config.get_line(line_id)
        if not line:
            return JSONResponse({"error": "no such line"}, status_code=404)
        lines_config.set_pinned(line_id, "")
        config.log_event(line["name"], "已解除手动指定出口")
        return {"ok": True}

    @router.post("/api/lines/{line_id}/switch")
    async def api_switch(request: Request, line_id: str):
        if (r := auth.guard(request)):
            return r
        line = lines_config.get_line(line_id)
        if not line:
            return JSONResponse({"error": "no such line"}, status_code=404)
        body = await config.read_json_object(request)
        if body is None:
            return JSONResponse({"error": "bad json"}, status_code=400)
        code, obj = runtime.switch_line(line, body)
        return JSONResponse(obj, status_code=code)

    @router.post("/api/lines/{line_id}/release")
    def api_release(request: Request, line_id: str):
        if (r := auth.guard(request)):
            return r
        runtime.stop_line(line_id)
        return {"ok": True}

    @router.post("/api/lines/{line_id}/check")
    def api_check(request: Request, line_id: str):
        if (r := auth.guard(request)):
            return r
        line = lines_config.get_line(line_id)
        if not line:
            return JSONResponse({"error": "line not ready"}, status_code=409)
        with runtime.line_lock(line_id):
            with runtime.lock:
                rt = dict(runtime.runtime.get(line_id) or {})
            proc = rt.get("proc")
            current = rt.get("current")
            if not current or not proc or proc.poll() is not None:
                return JSONResponse({"error": "line not ready"}, status_code=409)
            verdict = runtime.verify_exit(
                line,
                {
                    "host": current["host"],
                    "sessions": current.get("sessions"),
                    "ovpn": {"proto": current.get("proto", "")},
                },
            )
            if isinstance(verdict, str):
                return JSONResponse({"ready": False, "error": verdict}, status_code=502)
            with runtime.lock:
                live = runtime.runtime.get(line_id)
                if live and live.get("current"):
                    live["current"].update(verdict)
                    updated = dict(live["current"])
                else:
                    updated = {**current, **verdict}
            return {"ready": True, "current": updated}
