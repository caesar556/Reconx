"""Conservative black-box endpoint discovery.

Technique (HTB wildcard-response handling): probe a random nonexistent
path first and treat candidates that are indistinguishable from that
baseline as non-findings, so a soft-404/wildcard server cannot inflate
the inventory.

Safe methods only: HEAD first, then GET when HEAD is disallowed/auth-
challenged or a body is needed. Non-2xx statuses are recorded but only
401/403/405 (and, separately, a clean 2xx) can produce an endpoint;
5xx/429/404 never do.
"""

from __future__ import annotations

import logging
import secrets
from typing import Any, Callable, Optional

from reconx.modules.api.http_client import ApiHttpClient, HttpResult
from reconx.modules.api.intelligence.auth_detector import (
    detect_from_response,
    merge_auth_indications,
)
from reconx.modules.api.intelligence.endpoint_analyzer import make_endpoint
from reconx.modules.api.intelligence.response_analyzer import analyze_response
from reconx.modules.api.scope import normalize_path

logger = logging.getLogger(__name__)

# Statuses that suggest a real route exists but needs auth / a
# different method -- recorded as *potential*, never confirmed.
_POTENTIAL_STATUSES = (401, 403, 405)
_MAX_CONSECUTIVE_429 = 3


class _Baseline:
    def __init__(self, status: Optional[int], body_len: int, content_type: str):
        self.status = status
        self.body_len = body_len
        self.content_type = content_type

    def matches(self, result: HttpResult) -> bool:
        if result.status != self.status:
            return False
        if result.content_type != self.content_type:
            return False
        # HEAD bodies are always empty; only compare lengths when the
        # candidate response actually carried a body.
        if result.method == "HEAD" or not result.body:
            return True
        return len(result.body) == self.body_len


class BlackBoxDiscoverer:
    def __init__(self, client: ApiHttpClient, full_url_builder: Any,
                 source: str = "common_paths"):
        self.client = client
        self._build = full_url_builder
        # Default provenance for probed candidates; ``discover`` can
        # override per path via ``candidate_sources`` (e.g. built-in
        # dictionary vs operator paths file vs harvested links).
        self.source = source

    def _probe_baselines(self) -> dict[str, _Baseline]:
        token = secrets.token_hex(6)
        url = self._build(f"/__reconx_nonexistent_{token}__")
        baselines: dict[str, _Baseline] = {}
        for method in ("HEAD", "GET"):
            if self.client.budget_exhausted:
                break
            result = self.client.request(method, url)
            if result.status is not None and not result.error:
                baselines[method] = _Baseline(
                    result.status, len(result.body), result.content_type)
        return baselines

    def _probe(self, url: str) -> list[HttpResult]:
        """Return the probes performed, HEAD first then GET if useful."""
        probes: list[HttpResult] = []
        head = self.client.head(url)
        probes.append(head)
        if head.error in ("MAX_REQUESTS_EXCEEDED", "BLOCKED_REDIRECT"):
            return probes
        should_get = (
            head.status in _POTENTIAL_STATUSES
            or (head.status is not None and 200 <= head.status < 300)
        )
        if should_get and not self.client.budget_exhausted:
            probes.append(self.client.get(url))
        return probes

    @staticmethod
    def _classify(probes: list[HttpResult]) -> Optional[dict[str, Any]]:
        """Pick the strongest evidence across all probes.

        A HEAD 200 followed by a GET 401 still proves the route exists
        (method-specific auth), so any 2xx probe wins over a later
        challenge. Potential evidence is only used when no probe
        returned 2xx.
        """
        successful = [p for p in probes
                      if p.status is not None and 200 <= p.status < 300
                      and not p.error]
        if successful:
            get_probe = next((p for p in successful if p.method == "GET"), None)
            best = get_probe or successful[0]
            return {"result": best, "confirmed": True, "confidence": "medium",
                    "evidence_label": "OBSERVED",
                    "proved_by": best.method}
        potential = [p for p in probes if p.status in _POTENTIAL_STATUSES]
        if potential:
            return {"result": potential[-1], "confirmed": False,
                    "confidence": "low", "evidence_label": "INFERRED",
                    "proved_by": potential[-1].method}
        redirect = [p for p in probes
                    if p.status is not None and 300 <= p.status < 400]
        if redirect:
            return {"result": redirect[-1], "confirmed": False,
                    "confidence": "low", "evidence_label": "INFERRED",
                    "proved_by": redirect[-1].method}
        return None

    def discover(self, candidate_paths: list[str],
                 known_paths: Optional[set[str]] = None,
                 progress_callback: Optional[Callable[[dict[str, Any]], None]] = None,
                 candidate_sources: Optional[dict[str, str]] = None) \
            -> dict[str, Any]:
        known = {normalize_path(p) for p in (known_paths or set())}
        # Known/documented paths are not probed here; excluding them
        # from the total keeps the progress bar honest.
        paths = [normalize_path(p) for p in candidate_paths
                 if normalize_path(p) not in known]
        sources_by_path = {
            normalize_path(p): str(s)
            for p, s in (candidate_sources or {}).items()
        }
        baselines = self._probe_baselines()
        endpoints: list[dict[str, Any]] = []
        attempts: list[dict[str, Any]] = []
        skipped_budget = 0
        consecutive_429 = 0
        stop_reason: Optional[str] = None

        def emit_progress(index: int, path: str, result: Optional[str]) -> None:
            if progress_callback is None:
                return
            try:
                progress_callback({
                    "event": "progress", "stage": "black_box",
                    "completed": index, "total": len(paths),
                    "detail": path, "result": result,
                })
            except Exception:  # UI failures must never stop discovery
                logger.debug("black-box progress callback failed",
                             exc_info=True)

        for index, normalized in enumerate(paths, 1):
            url = self._build(normalized)
            if self.client.budget_exhausted:
                skipped_budget += 1
                attempts.append({"path": normalized, "url": url,
                                 "result": "SKIPPED_BUDGET"})
                emit_progress(index, normalized, "SKIPPED_BUDGET")
                continue
            probes = self._probe(url)
            final = probes[-1] if probes else None
            attempt: dict[str, Any] = {
                "path": normalized, "url": url,
                "status": final.status if final else None,
                "classification": final.classification if final else None,
                "method": final.method if final else None,
                "methods_probed": [p.method for p in probes],
                "error": final.error if final else "NO_PROBE",
            }
            attempts.append(attempt)

            if final is not None and final.status == 429 and not any(
                    200 <= p.status < 300 for p in probes
                    if p.status is not None and not p.error):
                consecutive_429 += 1
                if consecutive_429 >= _MAX_CONSECUTIVE_429:
                    stop_reason = "RATE_LIMITED"
                    emit_progress(index, normalized, "RATE_LIMITED")
                    break
                emit_progress(index, normalized, "RATE_LIMITED")
                continue
            consecutive_429 = 0

            candidate = self._classify(probes)
            if candidate is None:
                emit_progress(index, normalized, "NO_FINDING")
                continue
            baseline = baselines.get(candidate["result"].method)
            if baseline is not None and baseline.matches(candidate["result"]):
                attempt["result"] = "WILDCARD_MATCH"
                emit_progress(index, normalized, "WILDCARD_MATCH")
                continue  # indistinguishable from the soft-404 baseline
            if candidate["confirmed"]:
                attempt["result"] = "CONFIRMED"
            else:
                attempt["result"] = "POTENTIAL"

            result = candidate["result"]
            source_label = sources_by_path.get(normalized, self.source)
            attempt["source"] = source_label
            analysis = analyze_response(result.body,
                                        content_type=result.content_type,
                                        status=result.status)
            methods = [candidate.get("proved_by") or result.method]
            evidence: list[dict[str, Any]] = [{
                "source": source_label,
                "provenance": url,
                "status": result.status,
                "classification": result.classification,
                "method": result.method,
                "baseline_status": baseline.status if baseline else None,
                "classification_label": candidate["evidence_label"],
            }]
            # Every probe is evidence: HEAD 200 + GET 401 means the route
            # exists but GET needs auth, and both facts belong in the
            # report (dedupe below removes the duplicate chosen probe).
            for probe in probes:
                if probe.status is None:
                    continue
                evidence.append({
                    "source": source_label,
                    "provenance": url,
                    "status": probe.status,
                    "classification": probe.classification,
                    "method": probe.method,
                    "classification_label": (
                        "OBSERVED" if 200 <= probe.status < 300
                        else "INFERRED"),
                })
            # A challenge seen on *any* probe (e.g. HEAD 200, GET 401)
            # is real authentication evidence for the route.
            authentication: list[dict[str, Any]] = []
            for probe in probes:
                if probe.status is not None:
                    authentication = merge_auth_indications(
                        authentication,
                        detect_from_response(probe.status, probe.headers,
                                             source="observed_response"))
            endpoint = make_endpoint(
                normalized, methods, source=source_label,
                full_url=url, status=result.status,
                content_type=result.content_type or None,
                confidence=candidate["confidence"],
                confirmed=candidate["confirmed"],
                verification="observed" if candidate["confirmed"] else "potential",
                evidence=evidence,
                response_schema=analysis.get("schema"),
                authentication=authentication,
            )
            endpoint["response_analysis"] = {
                "is_json": analysis.get("is_json"),
                "is_pagination": analysis.get("is_pagination"),
                "is_error_response": analysis.get("is_error_response"),
                "response_fields": analysis.get("response_fields") or [],
                "response_fields_truncated": bool(
                    analysis.get("response_fields_truncated")),
            }
            endpoints.append(endpoint)
            emit_progress(index, normalized, attempt["result"])

        return {
            "endpoints": endpoints,
            "attempts": attempts,
            "baseline_status": (
                baselines["GET"].status if "GET" in baselines
                else baselines["HEAD"].status if "HEAD" in baselines else None),
            "skipped_budget": skipped_budget,
            "stop_reason": stop_reason,
        }
