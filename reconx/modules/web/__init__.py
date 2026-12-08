"""Web Asset Discovery package.

Keep this module light: importing a submodule should not pull in the
whole pipeline.  ``run_web_discovery`` is loaded lazily.
"""

from __future__ import annotations

from typing import Any

from reconx.modules.api.scope import ScopeError
from reconx.modules.web.scope import WebScope

__all__ = ["ScopeError", "WebScope", "run_web_discovery"]


def run_web_discovery(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Run web asset discovery (lazy import of the orchestrator)."""
    from reconx.modules.web.orchestrator import (
        run_web_discovery as _run_web_discovery,
    )

    return _run_web_discovery(*args, **kwargs)
