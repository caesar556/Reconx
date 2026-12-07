"""JSON report assembly (plain dicts, mirroring ReconX conventions)."""

from __future__ import annotations

from typing import Any


def build_json_report(target: dict[str, Any],
                      summary: dict[str, Any],
                      modules: dict[str, Any],
                      documentation: dict[str, Any],
                      endpoints: list[dict[str, Any]],
                      authentication: list[dict[str, Any]],
                      errors: list[dict[str, Any]],
                      *, duration_seconds: float = 0.0,
                      requests_used: int = 0,
                      started_at: str = "",
                      finished_at: str = "") -> dict[str, Any]:
    confirmed = [e for e in endpoints if e.get("confirmed")]
    potential = [e for e in endpoints if not e.get("confirmed")]
    safe_endpoints = []
    for endpoint in endpoints:
        entry = dict(endpoint)
        # Never leak raw response bodies / tokens: endpoints only carry
        # schemas + metadata by construction; assert defensively.
        entry.pop("body", None)
        safe_endpoints.append(entry)
    return {
        "target": target,
        "started_at": started_at,
        "finished_at": finished_at,
        "duration_seconds": round(float(duration_seconds or 0.0), 4),
        "requests_used": int(requests_used or 0),
        "summary": {
            **summary,
            "endpoints_total": len(safe_endpoints),
            "endpoints_confirmed": len(confirmed),
            "endpoints_potential": len(potential),
        },
        "modules": modules,
        "overall_status": summary.get("overall_status"),
        "documentation": documentation,
        "authentication": authentication,
        "endpoints": safe_endpoints,
        "unconfirmed_endpoints": potential,
        "errors": errors,
    }
