"""HTML page routes for dashboard, lines, pool, settings, and logs."""

import json
import time
import urllib.parse

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse

from ..pool_groups import group_navigation, line_scope, resolve_group, session_ceiling

from ..panel import auth, config, lines_config, runtime


def _tail_lines(path, n, chunk=262144):
    """Last n lines without reading the whole (unbounded) log file."""
    with open(path, "rb") as f:
        f.seek(0, 2)
        size = f.tell()
        data = b""
        while size > 0 and data.count(b"\n") <= n:
            step = min(chunk, size)
            size -= step
            f.seek(size)
            data = f.read(step) + data
    return data.decode(errors="ignore").strip().splitlines()[-n:]


def _ctx(request, **extra):
    return {
        "prefix": config.PREFIX,
        "csrf_token": auth.csrf_token_for(request),
        **extra,
    }


def register(router: APIRouter, templates):
    @router.get("/", response_class=HTMLResponse)
    def dashboard(request: Request):
        if (r := auth.guard(request)):
            return r
        lines = [runtime.line_status(l) for l in lines_config.load_lines()]
        for s_ in lines:
            if s_["current"]:
                s_["shared"] = lines_config.shared_risk(
                    s_["current"].get("sessions"), s_["current"].get("purity")
                )
        return templates.TemplateResponse(
            request,
            "dashboard.html",
            _ctx(
                request,
                lines=lines,
                pool=config.core.pool_summary(),
                stats=lines_config.server_stats(runtime.line_status),
            ),
        )

    @router.get("/lines", response_class=HTMLResponse)
    def lines_page(request: Request):
        if (r := auth.guard(request)):
            return r
        return templates.TemplateResponse(
            request,
            "lines.html",
            _ctx(
                request,
                lines=[runtime.line_status(l) for l in lines_config.load_lines()],
                purity_sources=config.core.PURITY_SOURCES_META,
                purity_fields=config.core.PURITY_FIELDS_META,
                purity_presets=config.core.PURITY_PRESETS,
                default_purity_profile=config.core.DEFAULT_PURITY_PROFILE,
            ),
        )

    @router.get("/pool", response_class=HTMLResponse)
    def pool_page(
        request: Request,
        country: str = "",
        min_purity: str = "",
        seen_max: str = "",
        sess_min: str = "",
        sess_max: str = "",
        score_min: str = "",
        score_max: str = "",
        proto: str = "",
        seen_min: str = "",
        flag: str = "",
        q: str = "",
        sort: str = "probe",
        line_id: str = "",
        page: int = 1,
        per_page: int = 0,
    ):
        if (r := auth.guard(request)):
            return r
        lines = lines_config.load_lines()
        selected_line = resolve_group(lines, line_id)
        selected_group_id = selected_line["id"] if selected_line else "all"
        scope = line_scope(selected_line)
        sort = sort if sort in ("probe", "recent") else "probe"
        mp = -1 if min_purity == "" else config.core.toint(min_purity, -1)
        if not per_page:
            per_page = config.core.toint(config.SETTINGS.get("pool_per_page"), 20)
        per_page = min(200, max(5, per_page))
        page = max(1, page)
        effective_sess_max = session_ceiling(selected_line, sess_max)
        query_kwargs = dict(
            country=country,
            min_purity=mp,
            seen_max=seen_max,
            sess_min=sess_min,
            sess_max=effective_sess_max,
            score_min=score_min,
            score_max=score_max,
            proto=proto,
            seen_min=seen_min,
            flag=flag,
            per_page=per_page,
            countries=scope["countries"],
            protocols=scope["protocols"],
            search=q,
            sort=sort,
        )
        rows, total, countries = config.core.query_pool(page=page, **query_kwargs)
        pages = max(1, -(-total // per_page))
        if page > pages:
            page = pages
            rows, total, countries = config.core.query_pool(page=page, **query_kwargs)
        now = time.time()
        for e in rows:
            e["tier"] = config.core.tier_of(e, now)
            e["health"] = config.core.health_score(e, now)
            e["age_h"] = round((now - e.get("first_seen", now)) / 3600, 1)
            e["seen_ago_min"] = round((now - e.get("last_seen", now)) / 60, 1)
            e["has_config"] = bool(e.get("has_config"))
        return templates.TemplateResponse(
            request,
            "pool.html",
            _ctx(
                request,
                rows=rows,
                total=total,
                page=page,
                pages=pages,
                per_page=per_page,
                pool=config.core.pool_summary(),
                lines=lines,
                groups=group_navigation(lines, config.core.query_pool),
                selected_line=selected_line,
                selected_group_id=selected_group_id,
                scope=scope,
                countries=[
                    c
                    for c in countries
                    if not scope["countries"] or c.upper() in scope["countries"]
                ],
                country=country,
                min_purity="" if mp < 0 else mp,
                seen_max=seen_max,
                sess_min=sess_min,
                sess_max=effective_sess_max,
                score_min=score_min,
                score_max=score_max,
                proto=proto,
                seen_min=seen_min,
                flag=flag,
                q=q,
                sort=sort,
                qs=urllib.parse.urlencode(
                    {
                        k: v
                        for k, v in [
                            ("line_id", selected_group_id),
                            ("country", country),
                            ("min_purity", min_purity),
                            ("seen_max", seen_max),
                            ("sess_min", sess_min),
                            ("sess_max", sess_max),
                            ("score_min", score_min),
                            ("score_max", score_max),
                            ("proto", proto),
                            ("seen_min", seen_min),
                            ("flag", flag),
                            ("q", q),
                            ("sort", sort),
                            ("per_page", per_page),
                        ]
                        if v != ""
                    }
                ),
            ),
        )

    @router.get("/settings", response_class=HTMLResponse)
    def settings_page(request: Request):
        if (r := auth.guard(request)):
            return r
        return templates.TemplateResponse(
            request,
            "settings.html",
            _ctx(
                request,
                st=config.mask_settings(config.SETTINGS),
                collect_sources=[
                    {
                        "label": label,
                        "minutes": (config.SETTINGS.get("collect_intervals")
                                    or {}).get(label, ""),
                    }
                    for label in config.core.source_labels()
                ],
            ),
        )

    @router.get("/logs", response_class=HTMLResponse)
    def page_logs(request: Request):
        if (r := auth.guard(request)):
            return r
        events = []
        try:
            raw_lines = _tail_lines(config.EVENTS_FILE, 200)
            for line_text in reversed(raw_lines):
                try:
                    events.append(json.loads(line_text))
                except ValueError:
                    continue
        except Exception:
            pass
        singbox_logs = {}
        for line in lines_config.load_lines():
            safe_id = config.core.state.safe_filename_part(
                line["id"], fallback="line", max_len=32
            )
            try:
                tail = _tail_lines(config.WORK / f"singbox-{safe_id}.log", 30)
                singbox_logs[line["name"]] = "\n".join(tail)
            except Exception:
                singbox_logs[line["name"]] = "（无日志）"
        return templates.TemplateResponse(
            request,
            "logs.html",
            _ctx(request, events=events, singbox_logs=singbox_logs),
        )
