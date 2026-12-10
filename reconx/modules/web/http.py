"""Web-oriented HTTP client built on the shared API transport.

Reuses the scope validation, manual redirect handling, response cap,
safe-method policy and error taxonomy from ``ApiHttpClient``.  Two
things change:

* a browser-like ``Accept`` header, because pages and scripts are the
  target rather than JSON APIs;
* reservation-based pacing.  Concurrent fetchers reserve future slots
  under a lock and sleep *outside* it, so the configured delay is a
  true global request-rate limit instead of a serialization point.
"""

from __future__ import annotations

import time
from typing import Optional

from reconx.modules.api.http_client import ApiHttpClient

DEFAULT_ACCEPT = (
    "text/html,application/xhtml+xml,application/xml;q=0.9,"
    "text/plain;q=0.8,*/*;q=0.5"
)


class WebHttpClient(ApiHttpClient):
    def __init__(self, scope, budget_coordinator=None, **kwargs):
        kwargs.setdefault("user_agent", "reconx-web/1.0")
        super().__init__(scope, **kwargs)
        self._next_slot = 0.0
        # Optional shared budget (see web/budget.py): when wired, a
        # native request must also reserve from the coordinator that
        # the rate-limiting proxy enforces for external engines, so
        # max_requests is one aggregate cap rather than per-engine.
        self.budget_coordinator = budget_coordinator

    def _reserve_slot(self) -> bool:
        with self._lock:
            if self.request_count >= self.max_requests:
                return False
            if self.budget_coordinator is not None and \
                    not self.budget_coordinator.reserve("native"):
                return False
            now = time.monotonic()
            wait = max(0.0, self._next_slot - now)
            self._next_slot = max(now, self._next_slot) + self.delay
            self.request_count += 1
        if wait > 0:
            self._sleeper(wait)
        return True

    def _headers(self, extra: Optional[dict[str, str]]) -> dict[str, str]:
        headers = super()._headers(extra)
        if not extra or not any(
            key.lower() == "accept" for key in extra
        ):
            headers["Accept"] = DEFAULT_ACCEPT
        return headers
