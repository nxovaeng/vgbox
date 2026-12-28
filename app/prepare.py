#!/usr/bin/env python3
"""prepare API facade: delegates to the modular stdlib-only `vgcore` package.

Preserves backward compatibility for `import prepare`, `python3 prepare.py serve`,
and `python3 prepare.py --self-test`.
"""

import sys
import types

from vgcore import (
    ABUSE_BAD_CATEGORIES,
    DEFAULT_PURITY_PROFILE,
    PURITY_FIELDS_META,
    PURITY_PRESETS,
    PURITY_SOURCES_META,
    attrs_abuseipdb,
    attrs_ip_api,
    attrs_ipapi_is,
    attrs_proxycheck,
    attrs_scamalytics,
    build_endpoint,
    check_purity_ipapi_is,
    check_purity_proxycheck,
    check_purity_scamalytics,
    clash,
    collect_once,
    delete_countries,
    fetch_mirror_nodes,
    fetch_nodes,
    get_node,
    health_score,
    is_source_enabled,
    load_pool,
    make_config,
    make_config_multi,
    manual_blocked,
    merge_pool,
    normalize_purity_profile,
    parse_csv,
    parse_ovpn,
    pool_count,
    pool_summary,
    preprobe,
    probe_endpoint,
    probe_sweep,
    purity,
    purity_sweep,
    query_pool,
    rank,
    record_dial_fail,
    save_pool,
    score_exit,
    score_exit_detail,
    state as _state,
    switch_selector,
    tier_of,
    toint,
    update_node,
)
from vgcore.pool_store import _db, _entry_to_row, _row_to_entry, _upsert
from vgcore.runner import (
    curl_proxy,
    do_prepare,
    do_switch,
    lease_watchdog,
    lock,
    runtime_state as state,
    stop_current,
    try_candidates,
    verify_exit,
)
from vgcore.server import Handler, collector, render_dashboard, self_test, serve

_STATE_ATTRS = frozenset(
    {
        "SINGBOX",
        "WORK",
        "PROXY_PORT",
        "API_BIND",
        "API_PORT",
        "TOKEN",
        "VPNGATE_API",
        "MIRROR_POOL_URL",
        "MIRROR_CONFIG_URL",
        "MIRROR_DATA_URL",
        "POOL_DB",
        "COLLECT_INTERVAL",
        "POOL_COUNTRIES",
        "PURITY_SWEEP_LIMIT",
        "BLACKLIST",
        "EXTRA_CSV_URLS",
        "FETCH_PROXY_URL",
        "SCAMALYTICS",
        "PROXYCHECK_KEY",
        "IPAPI_IS_KEY",
        "ABUSEIPDB_KEY",
        "CLASH_PORT",
        "WARM_CANDIDATES",
        "LAST_FETCH",
        "pool_lock",
        "_db_ready",
    }
)


class _PrepareModule(types.ModuleType):
    """Forward shared config/state attribute reads and writes to `vgcore.state`."""

    def __getattr__(self, name):
        if name in _STATE_ATTRS:
            return getattr(_state, name)
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

    def __setattr__(self, name, value):
        if name in _STATE_ATTRS:
            setattr(_state, name, value)
        else:
            super().__setattr__(name, value)


if __name__ != "__main__":
    sys.modules[__name__].__class__ = _PrepareModule


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--self-test":
        self_test()
    elif len(sys.argv) > 1 and sys.argv[1] == "serve":
        serve()
    else:
        print(__doc__)
