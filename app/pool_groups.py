"""Helpers for line-scoped node-pool views and group navigation."""


def resolve_group(lines, line_id=""):
    """Return the requested line, defaulting the pool view to the first line."""
    if line_id == "all":
        return None
    if line_id:
        return next((line for line in lines if line.get("id") == line_id), None)
    return lines[0] if lines else None


def line_scope(line):
    """Build the non-overridable candidate scope represented by one line."""
    if not line:
        return {"countries": None, "protocols": None, "sess_max": ""}
    return {
        "countries": line.get("whitelist") or [],
        "protocols": line.get("protocols") or [],
        "sess_max": line.get("max_sessions", ""),
    }


def session_ceiling(line, requested=""):
    """Allow tighter sessions filters, but never exceed the line's cap."""
    configured = (line or {}).get("max_sessions")
    if configured in (None, ""):
        return str(requested or "")
    try:
        cap = int(configured)
        return str(min(int(requested), cap)) if requested not in (None, "") else str(cap)
    except (TypeError, ValueError):
        return str(configured)


def group_navigation(lines, query_pool):
    """Return selectable groups with their candidate counts."""
    groups = []
    _, total, _ = query_pool(page=1, per_page=1)
    groups.append({"id": "all", "name": "全部节点", "count": total,
                   "countries": [], "protocols": []})
    for line in lines:
        scope = line_scope(line)
        _, count, _ = query_pool(page=1, per_page=1, **scope)
        groups.append({"id": line["id"], "name": line["name"],
                       "count": count, "countries": scope["countries"],
                       "protocols": scope["protocols"]})
    return groups
