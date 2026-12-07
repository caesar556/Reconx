"""ReconX API Mode: hybrid API discovery and intelligence.

Documentation-based + black-box endpoint discovery with response
schema/parameter intelligence. Deliberately *not* a vulnerability
scanner: safe HTTP methods only, no payloads, no auth bypass.
"""

from reconx.modules.api.orchestrator import run_api_discovery
from reconx.modules.api.scope import ApiScope, ScopeError

__all__ = ["run_api_discovery", "ApiScope", "ScopeError"]
