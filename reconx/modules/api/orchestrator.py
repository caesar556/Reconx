"""API Mode orchestrator: hybrid discovery pipeline.

Order: local spec/Postman + public documentation -> safe probing of
documented GET endpoints -> black-box common paths -> intelligence ->
reports. Documented GETs are probed before black-box work so the
request budget buys documented evidence first.

API security testing is intentionally absent: safe methods only, no
payloads, no credential guessing, no exploitation.
"""

from __future__ import annotations

import json
import logging
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from reconx.modules.api.discovery.common_paths import (
    COMMON_RESOURCES,
    DOCUMENTATION_PATHS,
    build_candidate_paths,
    load_paths_file,
)
from reconx.modules.api.discovery.documentation import (
    DocumentationDiscovery,
    parse_spec_text,
)
from reconx.modules.api.discovery.endpoint_discovery import BlackBoxDiscoverer
from reconx.modules.api.discovery.harvest import Harvester
from reconx.modules.api.http_client import ApiHttpClient
from reconx.modules.api.intelligence.auth_detector import (
    detect_from_response,
    merge_auth_indications,
)
from reconx.modules.api.intelligence.endpoint_analyzer import merge_endpoints
from reconx.modules.api.intelligence.parameter_analyzer import (
    merge_parameters,
    observed_response_parameters,
)
from reconx.modules.api.intelligence.response_analyzer import analyze_response
from reconx.modules.api.reporting.json_report import build_json_report
from reconx.modules.api.reporting.markdown_report import render_markdown
from reconx.modules.api.scope import ApiScope, normalize_path

logger = logging.getLogger(__name__)

# Documentation probe outcomes that mean "nothing there" (as opposed to
# inaccessible or failed, which are reported separately).
_ZERO_RESULT_OUTCOMES = ("NOT_FOUND", "NOT_A_SPEC", "EMPTY_SPEC")
_UNAVAILABLE_OUTCOMES = ("AUTH_REQUIRED", "RATE_LIMITED", "SERVER_ERROR",
                         "SKIPPED", "SKIPPED_BUDGET")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _read_local_spec(path: Path, builder: Any) -> dict[str, Any]:
    return parse_spec_text(path.read_text(encoding="utf-8", errors="ignore"),
                           f"spec_file:{path}", builder)


def _read_local_postman(path: Path, builder: Any) -> dict[str, Any]:
    from reconx.modules.api.discovery.postman_parser import parse_postman_collection
    doc = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    return parse_postman_collection(doc, f"postman_file:{path}",
                                     full_url_builder=builder)


def _method_histogram(endpoints: list[dict[str, Any]]) -> dict[str, int]:
    histogram: dict[str, int] = {}
    for endpoint in endpoints:
        for method in endpoint.get("methods") or []:
            histogram[method] = histogram.get(method, 0) + 1
    return dict(sorted(histogram.items()))


def _apply_endpoint_probe(endpoint: dict[str, Any], result: Any,
                          url: str) -> None:
    """Merge one safe GET observation into a documented endpoint."""
    endpoint["status"] = result.status
    endpoint["content_type"] = result.content_type or endpoint.get("content_type")
    analysis = analyze_response(result.body, content_type=result.content_type,
                                status=result.status)
    endpoint["response_analysis"] = {
        "is_json": analysis.get("is_json"),
        "is_pagination": analysis.get("is_pagination"),
        "is_error_response": analysis.get("is_error_response"),
        "response_fields": analysis.get("response_fields") or [],
        "response_fields_truncated": bool(
            analysis.get("response_fields_truncated")),
    }
    if analysis.get("schema"):
        endpoint["observed_response_schema"] = analysis["schema"]
        if not endpoint.get("response_schema"):
            endpoint["response_schema"] = analysis["schema"]
    observed_params = observed_response_parameters(
        analysis.get("response_fields") or [])
    if observed_params:
        endpoint["parameters"] = merge_parameters(
            endpoint.get("parameters") or [], observed_params)
    endpoint["authentication"] = merge_auth_indications(
        endpoint.get("authentication") or [],
        detect_from_response(result.status, result.headers,
                             source="observed_response"))
    endpoint["evidence"] = list(endpoint.get("evidence") or []) + [{
        "source": "observed_response", "provenance": url,
        "status": result.status, "classification": result.classification,
        "method": "GET",
    }]
    # Truthful reconciliation of the documentation claim with the live
    # observation. A documented route answered with 404 is not silently
    # presented as confirmed.
    if result.status == 404:
        endpoint["confirmed"] = False
        endpoint["verification"] = "documented_unobserved"
        endpoint["confidence"] = "medium"
        endpoint["probe_discrepancy"] = "DOCUMENTED_BUT_404"
    elif result.status in (401, 403):
        endpoint["authentication_required"] = True
    elif 200 <= result.status < 300:
        endpoint["verification"] = "observed"


def run_api_discovery(base_url: str, *, spec_path: Any = None,
                      postman_path: Any = None, max_requests: int = 100,
                      timeout: float = 10.0, delay: float = 0.5,
                      output_dir: Any = None, report_format: str = "both",
                      token_env: Optional[str] = None,
                      verify_tls: bool = True,
                      execution_tracker: Any = None,
                      progress_callback: Optional[
                          Callable[[dict[str, Any]], None]] = None,
                      transport: Optional[Callable[..., Any]] = None,
                      sleeper: Callable[[float], None] = time.sleep,
                      probe_documented: bool = True,
                      max_response_bytes: int = 1_000_000,
                      common_paths_path: Any = None,
                      use_builtin_paths: bool = True,
                      harvest_links: bool = False) -> dict[str, Any]:
    """Run hybrid API discovery and return the report dict.

    ``progress_callback`` receives plain dict events
    (``stage_start`` / ``progress`` / ``stage_end``) for UI rendering;
    presentation failures never abort the scan.

    Raises ``ScopeError`` for a malformed/out-of-policy initial URL.
    Unavailable documentation never aborts the run.
    """
    if report_format not in ("json", "markdown", "both"):
        raise ValueError("report_format must be json, markdown or both")
    scope = ApiScope(base_url)  # explicit initial target (may raise)
    token = os.environ.get(token_env) if token_env else None
    if token_env and not token:
        logger.warning("Token environment variable %s is not set; "
                       "continuing unauthenticated", token_env)

    tracker = execution_tracker
    started = _utcnow()
    if tracker is not None:
        tracker.start("api_discovery")
    errors: list[dict[str, Any]] = []

    def track(name: str, status: str, detail: Any = None) -> None:
        if tracker is None:
            return
        if tracker.get(name) is None:
            tracker.start(name)
        if status == "COMPLETED":
            tracker.complete(name)
        elif status == "FAILED":
            tracker.fail(name, detail)
        elif status == "PARTIAL":
            tracker.partial(name, detail)
        elif status == "SKIPPED":
            tracker.skip(name, detail)
        elif status == "DEGRADED":
            tracker.degraded(name, detail)

    def emit(event: str, stage: str, **fields: Any) -> None:
        """Publish a UI-agnostic progress event.

        The orchestrator never imports a rendering library, and a
        broken/absent consumer must not be able to abort a scan.
        """
        if progress_callback is None:
            return
        payload: dict[str, Any] = {"event": event, "stage": stage}
        payload.update(fields)
        try:
            progress_callback(payload)
        except Exception:  # presentation failures are never fatal
            logger.debug("progress callback failed at stage %s", stage,
                         exc_info=True)

    client = ApiHttpClient(
        scope, max_requests=max_requests, timeout=timeout, delay=delay,
        max_response_bytes=max_response_bytes, verify_tls=verify_tls,
        token=token, transport=transport, sleeper=sleeper)
    builder = scope.build_url
    all_endpoints: list[dict[str, Any]] = []
    security_schemes: list[dict[str, Any]] = []
    documentation_result: dict[str, Any] = {"attempts": [], "specs": []}
    local_specs: list[dict[str, Any]] = []
    local_attempts: list[dict[str, Any]] = []
    local_failures = 0

    # -- Stage 1: documentation -----------------------------------------
    if tracker is not None:
        tracker.start("api_documentation")
    emit("stage_start", "documentation", total=len(DOCUMENTATION_PATHS))
    doc_status = "COMPLETED"
    doc_detail: Any = None
    try:
        for stage, reader, path in (
                ("spec_file", _read_local_spec, spec_path),
                ("postman_file", _read_local_postman, postman_path)):
            if not path:
                continue
            try:
                spec = reader(Path(path), builder)
                all_endpoints.extend(spec.get("endpoints") or [])
                security_schemes.extend(spec.get("security_schemes") or [])
                local_specs.append(spec)
                local_attempts.append({
                    "stage": stage, "source": str(path),
                    "result": "FOUND",
                    "endpoints": len(spec.get("endpoints") or []),
                    "kind": spec.get("kind"),
                })
            except Exception as error:
                local_failures += 1
                local_attempts.append({
                    "stage": stage, "source": str(path),
                    "result": "FAILED", "error": type(error).__name__,
                    "detail": str(error)[:300],
                })
                errors.append({"stage": stage, "error": type(error).__name__,
                               "detail": str(error)[:300]})

        discovery = DocumentationDiscovery(client, builder)
        documentation_result = discovery.discover(
            progress_callback=progress_callback)
        for spec in documentation_result.get("specs") or []:
            all_endpoints.extend(spec.get("endpoints") or [])
            security_schemes.extend(spec.get("security_schemes") or [])

        attempts = documentation_result.get("attempts") or []
        resolved = len([a for a in attempts if a.get("result") == "FOUND"]) \
            + len(local_specs)
        failed = len([a for a in attempts if a.get("result") == "FAILED"]) \
            + local_failures
        unavailable = len([a for a in attempts
                           if a.get("result") in _UNAVAILABLE_OUTCOMES])
        if resolved and (failed or unavailable):
            doc_status = "PARTIAL"
            doc_detail = "some documentation sources failed or were unavailable"
        elif resolved:
            doc_status = "COMPLETED"
            if len(attempts) < len(DOCUMENTATION_PATHS):
                doc_detail = "specification found; remaining locations skipped"
        elif failed and not unavailable:
            # Every possible location errored: a failed source, not a
            # clean "this API has no public docs" sweep.
            doc_status = "FAILED"
            doc_detail = "all documentation attempts failed"
        elif failed or unavailable:
            doc_status = "PARTIAL"
            doc_detail = "documentation was attempted but not fully reachable"
        else:
            doc_status = "COMPLETED"  # zero results, honestly reported
    except Exception as error:  # keep black-box discovery alive
        doc_status = "FAILED"
        doc_detail = str(error)
        errors.append({"stage": "api_documentation",
                       "error": type(error).__name__, "detail": str(error)[:300]})
        logger.warning("Documentation discovery failed: %s", error)
    track("api_documentation", doc_status, doc_detail)
    emit("stage_end", "documentation", status=doc_status,
         detail=doc_detail,
         total=len(documentation_result.get("attempts") or []))

    # -- Stage 2: probe documented GET endpoints (safe) ------------------
    if tracker is not None:
        tracker.start("api_intelligence")
    all_endpoints = merge_endpoints(all_endpoints)
    intelligence_status = "COMPLETED"
    intelligence_detail: Any = None
    budget_hit = False
    rate_limited = False
    probe_targets = [e for e in all_endpoints
                     if "GET" in (e.get("methods") or [])
                     and "{" not in e.get("path", "")]
    if probe_documented:
        total_probes = len(probe_targets)
        emit("stage_start", "documented", total=total_probes)
        probe_index = 0
        consecutive_429 = 0
        for endpoint in all_endpoints:
            if "GET" not in (endpoint.get("methods") or []):
                continue
            if "{" in endpoint.get("path", ""):
                # Never invent values for templated paths: probing would
                # require guessing parameter values (out of policy).
                endpoint["probe_skipped"] = "TEMPLATED_PATH"
                continue
            if client.budget_exhausted:
                budget_hit = True
                emit("progress", "documented", completed=probe_index,
                     total=total_probes, detail=endpoint["path"],
                     result="SKIPPED_BUDGET")
                errors.append({"stage": "api_intelligence",
                               "error": "MAX_REQUESTS_EXCEEDED",
                               "detail": "documented endpoint probing skipped: "
                                         "request budget exhausted"})
                break
            url = endpoint.get("full_url") or builder(endpoint["path"])
            result = client.get(url)
            probe_index += 1
            if result.error or result.status is None:
                # Documentation still stands; the failed probe is
                # recorded instead of being hidden.
                endpoint["probe_error"] = result.error or "NO_RESPONSE"
                endpoint["evidence"] = list(endpoint.get("evidence") or []) + [{
                    "source": "observed_probe", "provenance": url,
                    "error": result.error, "method": "GET",
                }]
                errors.append({"stage": "api_intelligence",
                               "error": result.error or "NO_RESPONSE",
                               "detail": f"probe failed for {endpoint['path']}"})
                consecutive_429 = 0
                emit("progress", "documented", completed=probe_index,
                     total=total_probes, detail=endpoint["path"],
                     result=result.error or "NO_RESPONSE")
                continue
            _apply_endpoint_probe(endpoint, result, url)
            emit("progress", "documented", completed=probe_index,
                 total=total_probes, detail=endpoint["path"],
                 result=endpoint.get("probe_discrepancy")
                 or result.classification)
            if result.status == 429:
                consecutive_429 += 1
                if consecutive_429 >= 3:
                    rate_limited = True
                    errors.append({
                        "stage": "api_intelligence",
                        "error": "RATE_LIMITED",
                        "detail": "documented endpoint probing stopped after "
                                  "three consecutive 429 responses",
                    })
                    break
            else:
                consecutive_429 = 0
        probe_failures = sum(1 for e in all_endpoints if e.get("probe_error"))
        if budget_hit:
            intelligence_status = "PARTIAL"
            intelligence_detail = "request budget exhausted"
        elif rate_limited:
            intelligence_status = "PARTIAL"
            intelligence_detail = "rate limited; probing stopped"
        elif probe_failures:
            intelligence_status = "PARTIAL"
            intelligence_detail = f"{probe_failures} documented probes failed"
    else:
        intelligence_status = "SKIPPED"
        intelligence_detail = "documented probing disabled"
        emit("stage_start", "documented", total=0)
    track("api_intelligence", intelligence_status, intelligence_detail)
    emit("stage_end", "documented", status=intelligence_status,
         detail=intelligence_detail)

    # -- Stage 2b (opt-in): harvest links/JS/sitemap routes -------------
    harvest_result: dict[str, Any] = {
        "candidates": {}, "attempts": [], "stats": {},
        "budget_exhausted": False,
    }
    if harvest_links:
        if tracker is not None:
            tracker.start("api_harvest")
        emit("stage_start", "harvest")
        try:
            harvest_result = Harvester(client, scope).harvest()
            harvest_found = sum(
                1 for a in harvest_result.get("attempts") or []
                if a.get("result") == "FOUND"
            )
            harvest_failed = sum(
                1 for a in harvest_result.get("attempts") or []
                if a.get("result") not in ("FOUND", "SKIPPED_BUDGET")
            )
            if harvest_result.get("budget_exhausted"):
                harvest_status = "PARTIAL"
                harvest_detail = "request budget exhausted during harvest"
            elif harvest_failed and harvest_found:
                harvest_status = "PARTIAL"
                harvest_detail = (
                    f"{harvest_failed} harvest fetch(es) failed")
            elif harvest_failed and not harvest_found:
                harvest_status = "FAILED"
                harvest_detail = "all harvest fetches failed"
            else:
                harvest_status = "COMPLETED"
                harvest_detail = None
        except Exception as error:  # harvesting must never abort discovery
            harvest_status = "FAILED"
            harvest_detail = str(error)
            errors.append({"stage": "api_harvest",
                           "error": type(error).__name__,
                           "detail": str(error)[:300]})
            logger.warning("Link harvesting failed: %s", error)
        track("api_harvest", harvest_status, harvest_detail)
        emit("stage_end", "harvest", status=harvest_status,
             detail=harvest_detail,
             total=len(harvest_result.get("candidates") or {}))
    else:
        track("api_harvest", "SKIPPED", "harvesting disabled")

    # -- Stage 3: black-box common paths ---------------------------------
    if tracker is not None:
        tracker.start("api_black_box")
    known_paths = {normalize_path(e["path"]) for e in all_endpoints if e.get("path")}

    # Dictionary resources: built-ins (unless disabled) plus the
    # operator paths file (unioned, deduplicated by the builder).
    # A broken paths file is recorded and non-fatal, like --spec.
    file_resources: tuple[str, ...] = ()
    paths_file_info: dict[str, Any] = {
        "path": str(common_paths_path) if common_paths_path else None,
        "accepted": 0, "skipped": 0, "result": None,
    }
    if common_paths_path:
        try:
            file_resources, file_stats = load_paths_file(common_paths_path)
            paths_file_info.update(file_stats)
            paths_file_info["result"] = "FOUND"
        except Exception as error:
            paths_file_info["result"] = "FAILED"
            paths_file_info["error"] = type(error).__name__
            paths_file_info["detail"] = str(error)[:300]
            errors.append({"stage": "api_black_box",
                           "error": type(error).__name__,
                           "detail": str(error)[:300]})
            logger.warning("Common paths file failed: %s", error)

    builtin_resources = COMMON_RESOURCES if use_builtin_paths else ()
    resources = tuple(dict.fromkeys(builtin_resources + file_resources))
    candidates = build_candidate_paths(scope.base_path, resources=resources)
    # Per-candidate provenance: paths-file resources keep their own
    # label even when they collide with a built-in path shape;
    # harvested paths (checked first) win on collision.
    candidate_sources: dict[str, str] = {}
    if common_paths_path and file_resources:
        builtin_paths = {
            normalize_path(p) for p in build_candidate_paths(
                scope.base_path, resources=builtin_resources)
        }
        for path in build_candidate_paths(scope.base_path,
                                          resources=file_resources):
            normalized = normalize_path(path)
            if normalized not in builtin_paths:
                candidate_sources[normalized] = "paths_file"
    # Harvested routes are target-specific evidence, unlike the
    # dictionary's generic guesses: probe them first so a default
    # budget reaches them instead of dying in the dictionary tail.
    harvested_paths = [
        normalize_path(p) for p in (harvest_result.get("candidates") or {})
    ]
    if harvested_paths:
        harvested_set = set(harvested_paths)
        candidates = harvested_paths + [
            p for p in candidates if normalize_path(p) not in harvested_set
        ]
        for harvested_path in harvested_paths:
            candidate_sources[harvested_path] = "harvest"
    pending_candidates = len([p for p in candidates
                              if normalize_path(p) not in known_paths])
    emit("stage_start", "black_box", total=pending_candidates)
    blackbox_result: dict[str, Any] = {"endpoints": [], "attempts": [],
                                       "skipped_budget": 0,
                                       "stop_reason": None}
    bb_status = "COMPLETED"
    bb_detail: Any = None
    if not candidates:
        bb_status, bb_detail = "SKIPPED", "no candidates"
    elif paths_file_info["result"] == "FAILED" and not resources:
        bb_status, bb_detail = "SKIPPED", "paths file failed; no resources"
    else:
        try:
            discoverer = BlackBoxDiscoverer(client, builder)
            blackbox_result = discoverer.discover(
                candidates, known_paths=known_paths,
                progress_callback=progress_callback,
                candidate_sources=candidate_sources)
            all_endpoints.extend(blackbox_result.get("endpoints") or [])
            attempts = blackbox_result.get("attempts") or []
            failures = [a for a in attempts if a.get("error")]
            if blackbox_result.get("stop_reason") == "RATE_LIMITED":
                bb_status, bb_detail = "PARTIAL", "rate limited; probing stopped"
                errors.append({"stage": "api_black_box",
                               "error": "RATE_LIMITED",
                               "detail": "black-box probing stopped after "
                                         "three consecutive 429 responses"})
            elif blackbox_result.get("skipped_budget"):
                bb_status, bb_detail = "PARTIAL", "request budget exhausted"
                errors.append({"stage": "api_black_box",
                               "error": "MAX_REQUESTS_EXCEEDED",
                               "detail": "some candidates skipped: request "
                                         "budget exhausted"})
            elif attempts and len(failures) == len(attempts):
                bb_status, bb_detail = "FAILED", "all black-box probes failed"
            else:
                bb_status = "COMPLETED"
        except Exception as error:
            bb_status, bb_detail = "FAILED", str(error)
            errors.append({"stage": "api_black_box",
                           "error": type(error).__name__, "detail": str(error)[:300]})
            logger.warning("Black-box discovery failed: %s", error)
    track("api_black_box", bb_status, bb_detail)
    emit("stage_end", "black_box", status=bb_status, detail=bb_detail)

    # Merge black-box finds into the documented/probed endpoints.
    all_endpoints = merge_endpoints(all_endpoints)

    # Attach observed-response params and ensure full URLs exist.
    for endpoint in all_endpoints:
        analysis = endpoint.get("response_analysis") or {}
        if analysis.get("response_fields"):
            endpoint["parameters"] = merge_parameters(
                endpoint.get("parameters") or [],
                observed_response_parameters(analysis["response_fields"]))
        if not endpoint.get("full_url"):
            endpoint["full_url"] = builder(endpoint["path"])
        endpoint["authentication"] = merge_auth_indications(
            endpoint.get("authentication") or [])
        security_schemes.extend(endpoint.get("authentication") or [])

    security_schemes = merge_auth_indications(security_schemes)
    finished = _utcnow()
    duration = (finished - started).total_seconds()

    sub_statuses = tracker.to_dict() if tracker is not None else {}
    if tracker is None:
        overall = "COMPLETED" if all_endpoints else "PARTIAL"
    else:
        doc_state = sub_statuses.get("api_documentation", {}).get("status")
        bb_state = sub_statuses.get("api_black_box", {}).get("status")
        stage_statuses = [sub_statuses.get(name, {}).get("status")
                          for name in ("api_documentation", "api_intelligence",
                                       "api_harvest", "api_black_box")]
        if not all_endpoints and doc_state == "FAILED" and bb_state == "FAILED":
            overall = "FAILED"
        elif any(status in ("PARTIAL", "FAILED") for status in stage_statuses):
            overall = "PARTIAL"
        else:
            overall = "COMPLETED"
    track("api_discovery", overall,
          "partial: some sources failed or were skipped"
          if overall == "PARTIAL" else None)
    sub_statuses = tracker.to_dict() if tracker is not None else {}

    attempts = documentation_result.get("attempts") or []
    summary = {
        "overall_status": overall,
        "documentation_sources_found": len(documentation_result.get("specs") or [])
        + len(local_specs),
        "sources_zero_results": sum(
            1 for a in attempts if a.get("result") in _ZERO_RESULT_OUTCOMES),
        "sources_failed": len([a for a in attempts if a.get("result") == "FAILED"])
        + local_failures,
        "sources_unavailable": sum(
            1 for a in attempts if a.get("result") in _UNAVAILABLE_OUTCOMES),
        "black_box_attempts": len(blackbox_result.get("attempts") or []),
        "black_box_confirmed": len([e for e in blackbox_result.get("endpoints") or []
                                    if e.get("confirmed")]),
        "token_provided": client.token_provided,
        "verify_tls": verify_tls,
        "max_requests": max_requests,
        "methods": _method_histogram(all_endpoints),
        "common_paths_file_resources": len(file_resources),
        "common_paths_file_result": paths_file_info.get("result"),
        "builtin_paths_enabled": use_builtin_paths,
        "harvest_enabled": harvest_links,
        "harvested_candidates": len(harvest_result.get("candidates") or {}),
    }
    target = {
        "base_url": scope.base_url,
        "scheme": scope.scheme,
        "host": scope.host,
        "port": scope.port,
        "base_path": scope.base_path,
    }
    documentation_out = {
        "local_sources": local_attempts,
        "attempts": attempts,
        "specs": [{"kind": s.get("kind"), "version": s.get("version"),
                   "title": s.get("title"), "source": s.get("source"),
                   "endpoints": len(s.get("endpoints") or []),
                   "unresolved_refs": s.get("unresolved_refs") or []}
                  for s in (local_specs
                            + list(documentation_result.get("specs") or []))],
        "black_box_attempts": blackbox_result.get("attempts") or [],
        "baseline_status": blackbox_result.get("baseline_status"),
        "stop_reason": blackbox_result.get("stop_reason"),
        "documentation_stop_reason": documentation_result.get("stop_reason"),
        "common_paths_file": paths_file_info,
        "builtin_paths_enabled": use_builtin_paths,
        "harvest": {
            "enabled": harvest_links,
            "attempts": harvest_result.get("attempts") or [],
            "stats": harvest_result.get("stats") or {},
            "candidates": sorted(harvest_result.get("candidates") or {}),
        },
    }
    report = build_json_report(
        target, summary, sub_statuses, documentation_out, all_endpoints,
        security_schemes, errors, duration_seconds=duration,
        requests_used=client.request_count,
        started_at=started.isoformat(), finished_at=finished.isoformat())
    report["overall_status"] = overall

    emit("stage_start", "reporting")
    report["written_files"] = []
    if output_dir is not None:
        try:
            _write_reports(Path(output_dir), report, report_format)
        except (OSError, ValueError) as error:
            emit("stage_end", "reporting", status="FAILED",
                 detail=str(error)[:200])
            raise
    emit("progress", "reporting", completed=1, total=1)
    emit("stage_end", "reporting", status="COMPLETED")
    logger.info("API discovery %s: %d endpoints (%d requests)",
                overall, len(all_endpoints), client.request_count)
    return report


def _report_paths(output: Path, fmt: str) -> dict[str, Path]:
    suffix = output.suffix.lower()
    if suffix in (".json", ".md"):
        return {
            "json": output if suffix == ".json" else output.with_suffix(".json"),
            "markdown": output if suffix == ".md" else output.with_suffix(".md"),
        }
    return {"json": output / "api_report.json",
            "markdown": output / "api_report.md"}


def _write_reports(output: Path, report: dict[str, Any], fmt: str) -> list[str]:
    paths = _report_paths(output, fmt)
    enabled = [name for name in ("json", "markdown")
               if fmt == "both" or fmt == name]
    report["written_files"] = [str(paths[name]) for name in enabled]
    for name in enabled:
        path = paths[name]
        path.parent.mkdir(parents=True, exist_ok=True)
        if name == "json":
            path.write_text(json.dumps(report, indent=2, default=str),
                            encoding="utf-8")
        else:
            path.write_text(render_markdown(report), encoding="utf-8")
    return report["written_files"]
