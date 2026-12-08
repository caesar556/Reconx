"""Stage modules for the web discovery pipeline.

Each stage owns one responsibility and returns a plain result plus a
truthful status.  ``orchestrator`` wires them together.
"""

from __future__ import annotations

from reconx.modules.web.discovery.asset_files import (
    run_robots_stage,
    run_security_txt_stage,
    run_sitemaps_stage,
)
from reconx.modules.web.discovery.correlation_stage import (
    run_correlation_stage,
)
from reconx.modules.web.discovery.crawl_stage import (
    javascript_seed_urls,
    run_crawl_stage,
)
from reconx.modules.web.discovery.js_stage import run_javascript_stage

__all__ = [
    "javascript_seed_urls",
    "run_correlation_stage",
    "run_crawl_stage",
    "run_javascript_stage",
    "run_robots_stage",
    "run_security_txt_stage",
    "run_sitemaps_stage",
]
