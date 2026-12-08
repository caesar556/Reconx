"""JavaScript mining: collection, static extraction, secrets, correlation."""

from __future__ import annotations

from reconx.modules.web.js.collect import (
    build_resource_registry,
    collect_javascript,
    extract_js_references,
    is_hashed_filename,
    is_versioned_filename,
)
from reconx.modules.web.js.correlation import build_correlation
from reconx.modules.web.js.extract import (
    extract_domains,
    extract_endpoints,
    extract_frameworks_from_js,
    extract_routes,
    extract_source_maps,
    merge_endpoint_observations,
    merge_endpoint_sets,
)
from reconx.modules.web.js.jsluice import (
    jsluice_available,
    parse_secret_records,
    parse_url_records,
    run_jsluice,
    summarize_jsluice,
)
from reconx.modules.web.js.secrets import (
    make_tool_finding,
    merge_secret_findings,
    redact_secret,
    redact_text,
    scan_secrets,
)

__all__ = [
    "build_correlation",
    "build_resource_registry",
    "collect_javascript",
    "extract_domains",
    "extract_endpoints",
    "extract_frameworks_from_js",
    "extract_js_references",
    "extract_routes",
    "extract_source_maps",
    "is_hashed_filename",
    "is_versioned_filename",
    "jsluice_available",
    "make_tool_finding",
    "merge_endpoint_observations",
    "merge_endpoint_sets",
    "merge_secret_findings",
    "parse_secret_records",
    "parse_url_records",
    "redact_secret",
    "redact_text",
    "run_jsluice",
    "scan_secrets",
    "summarize_jsluice",
]
