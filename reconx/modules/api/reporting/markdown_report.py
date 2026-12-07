"""Human-readable Markdown report. Inferred/potential findings are
labelled as such -- never presented as confirmed."""

from __future__ import annotations

from typing import Any


def _md(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def _param_rows(endpoint: dict[str, Any]) -> list[str]:
    rows = []
    for param in endpoint.get("parameters") or []:
        rows.append(
            "| {name} | {loc} | {req} | {typ} | {cls} | {prov} |".format(
                name=_md(param.get("name")), loc=_md(param.get("in")),
                req=_md(param.get("required")),
                typ=_md(param.get("type") or param.get("format")),
                cls=_md(param.get("classification")),
                prov=_md(param.get("provenance"))))
    return rows


def _schema_summary(schema: Any) -> str:
    if not isinstance(schema, dict) or not schema:
        return "—"
    stype = schema.get("type") or "unknown"
    if stype == "object" and isinstance(schema.get("properties"), dict):
        props = ", ".join(sorted(schema["properties"].keys())[:20])
        return f"object {{{props}}}"
    if stype == "array":
        return "array"
    return stype


def render_markdown(report: dict[str, Any]) -> str:
    target = report.get("target") or {}
    summary = report.get("summary") or {}
    lines: list[str] = []
    lines.append("# ReconX API Discovery Report")
    lines.append("")
    lines.append(f"- **Target:** `{_md(target.get('base_url'))}`")
    lines.append(f"- **Overall status:** {_md(report.get('overall_status'))}")
    lines.append(f"- **Duration:** {report.get('duration_seconds', 0)}s, "
                 f"requests used: {report.get('requests_used', 0)}")
    lines.append(f"- **Endpoints:** {summary.get('endpoints_total', 0)} "
                 f"({summary.get('endpoints_confirmed', 0)} confirmed, "
                 f"{summary.get('endpoints_potential', 0)} potential/unconfirmed)")
    lines.append("")
    lines.append("## Discovery summary")
    lines.append("")
    lines.append(f"- Documentation sources found: "
                 f"{summary.get('documentation_sources_found', 0)}")
    lines.append(f"- Sources with zero results: "
                 f"{summary.get('sources_zero_results', 0)}")
    lines.append(f"- Failed sources: {summary.get('sources_failed', 0)}")
    lines.append(f"- Unavailable sources (auth/rate/skip): "
                 f"{summary.get('sources_unavailable', 0)}")
    methods = summary.get("methods") or {}
    if methods:
        lines.append("- HTTP methods in inventory (documented + observed): "
                     + ", ".join(f"{m} ({c})" for m, c in methods.items()))
    lines.append("")

    documentation = report.get("documentation") or {}
    lines.append("## Documentation discovery results")
    lines.append("")
    attempts = documentation.get("attempts") or []
    if attempts:
        lines.append("| Path | Status | Result |")
        lines.append("| --- | --- | --- |")
        for attempt in attempts:
            lines.append(f"| {_md(attempt.get('path'))} | "
                         f"{_md(attempt.get('status'))} | "
                         f"{_md(attempt.get('result'))} |")
    else:
        lines.append("No documentation locations were attempted.")
    lines.append("")
    local_sources = documentation.get("local_sources") or []
    for source in local_sources:
        lines.append(f"- Local {_md(source.get('stage'))}: "
                     f"{_md(source.get('source'))} — "
                     f"{_md(source.get('result'))}")
    if local_sources:
        lines.append("")
    lines.append(f"- Black-box candidates probed: "
                 f"{summary.get('black_box_attempts', 0)}; "
                 f"confirmed: {summary.get('black_box_confirmed', 0)}")
    lines.append(f"- Wildcard/soft-404 baseline status: "
                 f"{_md(documentation.get('baseline_status'))}")
    if documentation.get("stop_reason"):
        lines.append(f"- Black-box stop reason: "
                     f"{_md(documentation.get('stop_reason'))}")
    if documentation.get("documentation_stop_reason"):
        lines.append(f"- Documentation discovery stop reason: "
                     f"{_md(documentation.get('documentation_stop_reason'))}")
    lines.append("")

    endpoints = report.get("endpoints") or []
    lines.append("## Endpoint inventory")
    lines.append("")
    if endpoints:
        lines.append("| Path | Methods | Sources | Status | Verification | Confidence | Confirmed |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- |")
        for ep in endpoints:
            lines.append(
                "| {path} | {methods} | {src} | {st} | {ver} | {conf} | {ok} |".format(
                    path=_md(ep.get("path")),
                    methods=_md(", ".join(ep.get("methods") or [])),
                    src=_md(", ".join(ep.get("discovered_from") or [])),
                    st=_md(ep.get("status")),
                    ver=_md(ep.get("verification")),
                    conf=_md(ep.get("confidence")),
                    ok="yes" if ep.get("confirmed") else "no (potential)"))
    else:
        lines.append("No endpoints were discovered.")
    lines.append("")

    lines.append("## Request parameters")
    lines.append("")
    any_params = False
    for ep in endpoints:
        request_params = [p for p in (ep.get("parameters") or [])
                          if p.get("in") != "response_body"]
        if request_params:
            any_params = True
            lines.append(f"### `{ep.get('path')}`")
            lines.append("")
            lines.append("| Name | Location | Required | Type | Classification | Provenance |")
            lines.append("| --- | --- | --- | --- | --- | --- |")
            lines.extend(_param_rows({"parameters": request_params}))
            lines.append("")
    if not any_params:
        lines.append("No request parameters were identified.")
        lines.append("")

    lines.append("## Observed response fields")
    lines.append("")
    any_fields = False
    for ep in endpoints:
        response_fields = [p for p in (ep.get("parameters") or [])
                           if p.get("in") == "response_body"]
        if response_fields:
            any_fields = True
            lines.append(f"### `{ep.get('path')}`")
            lines.append("")
            lines.append("| Field | Type | Nullable | Sensitive | Provenance |")
            lines.append("| --- | --- | --- | --- | --- |")
            for field in response_fields:
                lines.append(
                    f"| {_md(field.get('name'))} | {_md(field.get('type'))} | "
                    f"{_md(field.get('nullable'))} | "
                    f"{'yes (redacted)' if field.get('sensitive') else 'no'} | "
                    f"{_md(field.get('provenance'))} |")
            if (ep.get("response_analysis") or {}).get(
                    "response_fields_truncated"):
                lines.append("")
                lines.append("_Field extraction was capped for this "
                             "response (depth/field limit)._")
            lines.append("")
    if not any_fields:
        lines.append("No JSON response fields were observed.")
        lines.append("")

    lines.append("## Schema summaries")
    lines.append("")
    any_schema = False
    for ep in endpoints:
        schema = ep.get("response_schema")
        schemas = ep.get("response_schemas") or {}
        if schema or schemas:
            any_schema = True
            lines.append(f"- `{ep.get('path')}`: response "
                         f"`{_md(_schema_summary(schema))}`")
            if ep.get("request_body_schema"):
                lines.append(f"  - request body: "
                             f"`{_md(_schema_summary(ep.get('request_body_schema')))}`")
    if not any_schema:
        lines.append("No response/request schemas were observed or documented.")
    lines.append("")

    lines.append("## Authentication observations")
    lines.append("")
    auth_entries = report.get("authentication") or []
    if auth_entries:
        for entry in auth_entries:
            details = []
            for key, label in (("type", "type"), ("scheme", "scheme"),
                               ("in", "in"),
                               ("parameter_name", "param")):
                if entry.get(key):
                    details.append(f"{label}={_md(entry[key])}")
            lines.append(
                f"- {_md(entry.get('name'))}: "
                + (", ".join(details) if details else "mechanism detected")
                + f" ({_md(entry.get('classification'))}, "
                  f"provenance={_md(entry.get('provenance'))})")
    else:
        lines.append("No authentication mechanisms were identified.")
    lines.append("")

    unconfirmed = report.get("unconfirmed_endpoints") or []
    lines.append("## Unconfirmed endpoints (potential only)")
    lines.append("")
    if unconfirmed:
        for ep in unconfirmed:
            reason = ep.get("probe_discrepancy")
            lines.append(f"- `{_md(ep.get('path'))}` — status "
                         f"{_md(ep.get('status'))}, confidence "
                         f"{_md(ep.get('confidence'))} "
                         f"(not confirmed"
                         + (f"; {_md(reason)}" if reason else "") + ")")
    else:
        lines.append("None.")
    lines.append("")

    lines.append("## Errors and limitations")
    lines.append("")
    errors = report.get("errors") or []
    if errors:
        for error in errors:
            lines.append(f"- {_md(error.get('stage'))}: "
                         f"{_md(error.get('error'))} "
                         f"({_md(error.get('detail'))})")
    else:
        lines.append("No errors were recorded.")
    lines.append("")
    lines.append("- Inferred items are labelled `INFERRED` and are not "
                 "confirmed findings.")
    lines.append("- Safe methods only (GET/HEAD) were used; no "
                 "credential guessing, fuzzing, or vulnerability testing "
                 "was performed.")
    lines.append("- Black-box candidates are filtered against a random "
                 "nonexistent-path baseline; a wildcard server can "
                 "therefore suppress all black-box findings.")
    lines.append("- `DOCUMENTED`/`OBSERVED`/`INFERRED` labels reflect the "
                 "strongest available evidence; a documented route "
                 "answered with 404 is marked unconfirmed.")
    lines.append("- Response field/schema extraction is capped (depth 12, "
                 "200 schema properties, 500 fields) so a hostile or huge "
                 "JSON body cannot exhaust memory.")
    lines.append("")
    return "\n".join(lines)
