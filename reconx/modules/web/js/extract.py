"""Facade for static JavaScript intelligence.

The implementation is split by concern so each module stays small:

* :mod:`.endpoints` -- endpoint patterns and merging
* :mod:`.routes`    -- frontend/application routes
* :mod:`.signals`   -- frameworks, domains, source maps
"""

from __future__ import annotations

from reconx.modules.web.js.endpoints import (
    extract_endpoints,
    merge_endpoint_observations,
    merge_endpoint_sets,
)
from reconx.modules.web.js.routes import extract_routes
from reconx.modules.web.js.signals import (
    extract_domains,
    extract_frameworks_from_js,
    extract_source_maps,
)

__all__ = [
    "extract_domains",
    "extract_endpoints",
    "extract_frameworks_from_js",
    "extract_routes",
    "extract_source_maps",
    "merge_endpoint_observations",
    "merge_endpoint_sets",
]
