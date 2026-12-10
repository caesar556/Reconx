"""Markdown renderer for web discovery reports.

Kept separate from report assembly so presentation changes never touch
the report schema or sanitization logic.
"""

from __future__ import annotations

from typing import Any, Iterable


def _md(value: Any) -> str:
    text = " ".join(str(value if value is not None else "").split())
    return text.replace("|", "\\|").replace("`", "'")


def _table(headers: list[str], rows: Iterable[Iterable[Any]]) -> list[str]:
    rows = list(rows)
    if not rows:
        return ["_None._", ""]
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(_md(item) for item in row) + " |")
    lines.append("")
    return lines


def _section(lines: list[str], title: str) -> None:
    lines.append(f"## {title}")
    lines.append("")


def render_markdown(report: dict[str, Any]) -> str:
    """Render a report dict as a human-readable Markdown document."""
    summary = report.get("summary") or {}
    lines: list[str] = []
    lines.append("# ReconX Web Asset Discovery Report")
    lines.append("")
    target = report.get("target") or {}
    lines.append(f"- **Target:** `{_md(target.get('input'))}`")
    lines.append(f"- **Base domain:** `{_md(target.get('base_domain'))}`")
    lines.append(f"- **Status:** **{_md(report.get('overall_status'))}**")
    lines.append(f"- **Started:** {_md(report.get('started_at'))}")
    lines.append(f"- **Finished:** {_md(report.get('finished_at'))}")
    lines.append(f"- **Duration:** {report.get('duration_seconds', 0)}s")
    lines.append(f"- **Requests:** {report.get('requests_used', 0)}")
    budget = report.get("budget") or {}
    if budget:
        lines.append(
            f"- **Budget:** {budget.get('max_requests', 0)} requests, "
            f"depth {budget.get('depth', 0)}, delay {budget.get('delay', 0)}s"
        )
    lines.append("")

    _section(lines, "Summary")
    lines.append(
        f"- Pages crawled: **{summary.get('pages', 0)}** "
        f"({summary.get('pages_failed', 0)} failures)"
    )
    lines.append(
        f"- JavaScript resources: **{summary.get('javascript_resources', 0)}** "
        f"({summary.get('javascript_analyzed', 0)} analyzed)"
    )
    lines.append(f"- Endpoints: **{summary.get('endpoints', 0)}** "
                 f"({summary.get('endpoints_high_confidence', 0)} high confidence)")
    if summary.get("endpoints_all") is not None:
        lines.append(
            f"- Endpoint records: **{summary.get('endpoints_all')}** "
            f"({summary.get('endpoints_content', 0)} content links, "
            f"{summary.get('endpoints_framework_internal', 0)} "
            f"framework internals)"
        )
    lines.append(f"- Routes: **{summary.get('routes', 0)}**")
    lines.append(
        f"- Secret indicators: **{summary.get('secrets', 0)}** "
        f"(redacted), other indicators: **{summary.get('indicators', 0)}**"
    )
    lines.append(f"- Sitemap URLs: **{summary.get('sitemap_urls', 0)}**")
    lines.append(
        f"- security.txt: **{summary.get('security_txt_valid', 0)} valid**, "
        f"**{summary.get('security_txt_expired', 0)} expired**"
    )
    lines.append("")

    _section(lines, "robots.txt")
    robots = report.get("robots") or {}
    robots_summary = robots.get("summary") or {}
    lines.append(
        f"- Files parsed: {robots_summary.get('files', 0)} "
        f"({robots_summary.get('failed', 0)} failed)"
    )
    lines.append(
        f"- Allow rules: {len(robots_summary.get('allow_paths') or [])}, "
        f"Disallow rules: {len(robots_summary.get('disallow_paths') or [])}"
    )
    lines.append(
        f"- Duplicate directives: {robots_summary.get('duplicates', 0)}, "
        f"conflicts: {robots_summary.get('conflicts', 0)}"
    )
    lines.append("")
    interesting = robots_summary.get("interesting_paths") or []
    lines.append("### Interesting paths")
    lines.append("")
    lines.extend(_table(
        ["Path", "Confidence", "Tags", "Source"],
        [
            (item.get("value"), item.get("confidence"),
             ", ".join(item.get("tags") or []), item.get("source_url"))
            for item in interesting
        ],
    ))

    _section(lines, "Sitemaps")
    sitemaps = report.get("sitemaps") or {}
    sitemap_summary = sitemaps.get("summary") or {}
    lines.append(
        f"- Files: {sitemap_summary.get('files', 0)}, "
        f"indexes: {sitemap_summary.get('indexes', 0)}, "
        f"failed: {sitemap_summary.get('failed', 0)}"
    )
    lines.append(
        f"- URLs: {sitemap_summary.get('urls', 0)} "
        f"({sitemap_summary.get('pages', 0)} pages, "
        f"{sitemap_summary.get('assets', 0)} assets), "
        f"duplicates removed: {sitemap_summary.get('duplicates', 0)}"
    )
    failures = sitemaps.get("failures") or []
    if failures:
        lines.append("")
        lines.append("### Sitemap request failures")
        lines.append("")
        lines.extend(_table(
            ["URL", "Result", "Content-Type", "Detail", "Discovered from"],
            [
                (item.get("url"), item.get("error"),
                 item.get("content_type"), item.get("detail"),
                 item.get("discovered_from"))
                for item in failures
            ],
        ))
    lines.append("")
    analysis = sitemaps.get("analysis") or {}
    lines.append("### Interesting sitemap URLs")
    lines.append("")
    lines.extend(_table(
        ["URL", "Confidence", "Tags", "Last modified"],
        [
            (item.get("url"), item.get("confidence"),
             ", ".join(item.get("tags") or []), item.get("lastmod"))
            for item in (analysis.get("interesting") or [])
        ],
    ))
    lines.append("### Path clusters")
    lines.append("")
    lines.append(", ".join(
        f"`{_md(key)}` ({count})"
        for key, count in (analysis.get("clusters") or {}).items()
    ) or "_None._")
    lines.append("")

    _section(lines, "security.txt")
    security = report.get("security_txt") or {}
    security_summary = security.get("summary") or {}
    lines.append(
        f"- Files: {security_summary.get('files', 0)} "
        f"(valid: {security_summary.get('valid', 0)}, "
        f"expired: {security_summary.get('expired', 0)}, "
        f"invalid: {security_summary.get('invalid', 0)})"
    )
    for file in security.get("files") or []:
        lines.append(
            f"- `{_md(file.get('source_url'))}` -> **{_md(file.get('status'))}**"
        )
        expires = (file.get("fields") or {}).get("expires") or {}
        if expires.get("parsed"):
            lines.append(f"  - Expires: {_md(expires.get('parsed'))} "
                         f"(expired: {expires.get('expired')})")
        contacts = (file.get("fields") or {}).get("contact") or []
        if contacts:
            lines.append("  - Contacts (redacted): " + ", ".join(
                f"`{_md(contact.get('value'))}`" for contact in contacts
            ))
        for issue in file.get("issues") or []:
            lines.append(
                f"  - { _md(issue.get('severity', '')).upper() }: "
                f"{_md(issue.get('code'))} - {_md(issue.get('detail'))}"
            )
    lines.append("")

    _section(lines, "Crawl")
    crawl = report.get("crawl") or {}
    lines.append(f"- Engines: {', '.join(crawl.get('engines') or []) or 'none'}")
    lines.append(
        f"- Pages: {len(crawl.get('pages') or [])}, "
        f"failures: {len(crawl.get('failures') or [])}, "
        f"skipped: {len(crawl.get('skipped') or [])}"
    )
    if crawl.get("discovered_urls"):
        lines.append(
            f"- Katana-discovered URLs: {crawl.get('discovered_urls')} "
            f"(scope-filtered)"
        )
    lines.append("")
    lines.extend(_table(
        ["Page", "Status", "Depth", "Scripts", "Frameworks"],
        [
            (page.get("url"), page.get("status"), page.get("depth"),
             page.get("scripts"), ", ".join(page.get("frameworks") or []))
            for page in (crawl.get("pages") or [])
        ],
    ))
    csp_hosts = crawl.get("csp_hosts") or []
    if csp_hosts:
        lines.append("")
        lines.append("### CSP-referenced hosts")
        lines.append("")
        lines.extend(_table(
            ["Host", "Seen on"],
            [
                (item.get("host"),
                 ", ".join(item.get("source_urls") or []))
                for item in csp_hosts
            ],
        ))

    _section(lines, "JavaScript")
    javascript = report.get("javascript") or {}
    stats = javascript.get("stats") or {}
    lines.append(
        f"- Resources: {stats.get('total', 0)} "
        f"({stats.get('external', 0)} external, {stats.get('inline', 0)} inline), "
        f"analyzed: {stats.get('analyzed', 0)}, failed: {stats.get('failed', 0)}"
    )
    reasons = stats.get("failure_reasons") or {}
    if reasons:
        lines.append("- Outcomes: " + ", ".join(
            f"{reason} x{count}" for reason, count in sorted(reasons.items())
        ))
    skipped_reasons = stats.get("skipped_reasons") or {}
    if skipped_reasons:
        lines.append("- Skipped: " + ", ".join(
            f"{reason} x{count}"
            for reason, count in sorted(skipped_reasons.items())
        ))
    frameworks = javascript.get("frameworks") or {}
    if frameworks.get("names"):
        lines.append("- Frameworks: " + ", ".join(frameworks["names"]))
    jsluice = javascript.get("jsluice") or {}
    lines.append(
        f"- jsluice: {'available' if jsluice.get('available') else 'not available'}, "
        f"{jsluice.get('files', 0)} files, {jsluice.get('endpoints', 0)} URLs"
    )
    lines.append("")
    lines.append("### Endpoints")
    lines.append("")
    lines.extend(_table(
        ["Endpoint", "Methods", "Confidence", "Category", "Kind", "Tags",
         "Dynamic"],
        [
            (endpoint.get("value"), ", ".join(endpoint.get("methods") or []),
             endpoint.get("confidence"), endpoint.get("category"),
             endpoint.get("kind"),
             ", ".join(endpoint.get("tags") or []),
             "yes" if endpoint.get("dynamic") else "no")
            for endpoint in (javascript.get("endpoints") or [])
        ],
    ))
    lines.append("### Routes")
    lines.append("")
    lines.extend(_table(
        ["Route", "Kind", "Confidence", "Tags", "Auth"],
        [
            (route.get("value"), route.get("route_kind"),
             route.get("confidence"), ", ".join(route.get("tags") or []),
             "yes" if route.get("auth_related") else "no")
            for route in (javascript.get("routes") or [])
        ],
    ))
    lines.append("### Secret indicators (redacted)")
    lines.append("")
    lines.extend(_table(
        ["Kind", "Type", "Confidence", "Value", "File"],
        [
            (item.get("kind"), item.get("type"), item.get("confidence"),
             item.get("value"),
             _sources(item))
            for item in (javascript.get("secrets") or [])
        ],
    ))
    lines.append("### Other indicators")
    lines.append("")
    lines.extend(_table(
        ["Kind", "Confidence", "Value", "File"],
        [
            (item.get("kind"), item.get("confidence"), item.get("value"),
             _sources(item))
            for item in (javascript.get("indicators") or [])
        ],
    ))
    lines.append("### Public identifiers (not treated as credentials)")
    lines.append("")
    lines.extend(_table(
        ["Kind", "Confidence", "Value", "File"],
        [
            (item.get("kind"), item.get("confidence"), item.get("value"),
             _sources(item))
            for item in (javascript.get("public_identifiers") or [])
        ],
    ))
    domains = javascript.get("domains") or {}
    if domains:
        lines.append("### Referenced domains")
        lines.append("")
        lines.append(", ".join(
            f"`{_md(host)}` ({entry.get('count', 0)})"
            for host, entry in list(domains.items())
        ))
        lines.append("")

    _section(lines, "Correlation")
    correlation = report.get("correlation") or {}
    correlation_summary = correlation.get("summary") or {}
    lines.append(
        f"- Pages with scripts: {correlation_summary.get('pages_with_scripts', 0)}"
    )
    lines.append(
        f"- Shared endpoints: {correlation_summary.get('shared_endpoints', 0)}, "
        f"shared routes: {correlation_summary.get('shared_routes', 0)}, "
        f"shared indicators: {correlation_summary.get('shared_indicators', 0)}"
    )
    lines.append("")
    lines.extend(_table(
        ["Shared endpoint", "Confidence", "Scripts", "Pages", "Tags"],
        [
            (item.get("value"), item.get("confidence"), item.get("scripts"),
             item.get("pages"), ", ".join(item.get("tags") or []))
            for item in (correlation.get("shared_endpoints") or [])
        ],
    ))

    _katana_section(lines, report)
    lines.append("")
    _jsluice_section(lines, report)
    lines.append("")

    _section(lines, "Modules")
    lines.extend(_table(
        ["Module", "Status", "Detail"],
        [
            (name, entry.get("status"), entry.get("error"))
            for name, entry in (report.get("modules") or {}).items()
        ],
    ))

    errors = report.get("errors") or []
    _section(lines, "Errors and limitations")
    if errors:
        for error in errors:
            lines.append(
                f"- **{_md(error.get('stage'))}**: {_md(error.get('error'))} - "
                f"{_md(error.get('detail'))}"
            )
    else:
        lines.append("_No errors recorded._")
    lines.append("")

    written = report.get("written_files") or []
    if written:
        _section(lines, "Generated files")
        for path in written:
            lines.append(f"- `{_md(path)}`")
        lines.append("")

    _section(lines, "Notes")
    for note in report.get("notes") or []:
        lines.append(f"- {_md(note)}")
    lines.append("")
    return "\n".join(lines)


def _tool_target_header(lines: list[str], title: str,
                        report: dict[str, Any]) -> None:
    lines.append(f"# {title}")
    lines.append("")
    target = report.get("target") or {}
    lines.append(f"- **Target:** `{_md(target.get('input'))}`")
    lines.append(f"- **Base domain:** `{_md(target.get('base_domain'))}`")
    lines.append(f"- **Scan status:** **{_md(report.get('overall_status'))}**")
    lines.append(f"- **Generated:** {_md(report.get('finished_at'))}")
    lines.append("")


def _tool_source(record: dict[str, Any]) -> Any:
    occurrences = record.get("occurrences") or []
    if occurrences:
        first = occurrences[0] or {}
        return first.get("source_file") or first.get("source_url")
    return record.get("source_file") or record.get("source_url")


def _sources(record: dict[str, Any]) -> Any:
    context = record.get("context") or {}
    sources = context.get("source_files") or []
    if isinstance(sources, (list, tuple)):
        return ", ".join(str(item) for item in sources)
    return sources or record.get("source_file")


def _katana_section(lines: list[str], report: dict[str, Any]) -> None:
    """Append the complete Katana section to the main report lines."""
    tool = (report.get("tools") or {}).get("katana") or {}
    urls = tool.get("urls") or []

    _section(lines, "Katana")
    if tool.get("available"):
        lines.append("- Engine: **used**")
    else:
        lines.append("- Engine: **not used** "
                     "(disabled or binary not found)")
    lines.append(
        f"- URLs discovered: **{tool.get('url_count', len(urls))}**"
    )
    lines.append(
        f"- Out-of-scope URLs dropped: {tool.get('dropped_out_of_scope', 0)}"
    )
    lines.append(
        f"- Malformed output lines: {tool.get('malformed_lines', 0)}"
    )
    if tool.get("returncode") is not None:
        lines.append(f"- Return code: {tool.get('returncode')}")
    if tool.get("timed_out"):
        lines.append("- Timed out: **yes**")
    if tool.get("partial"):
        lines.append("- Partial output: **yes**")
    if tool.get("error"):
        lines.append(f"- Error: `{_md(tool.get('error'))}`")
    if tool.get("detail"):
        lines.append(f"- Detail: {_md(tool.get('detail'))}")
    lines.append("")

    if not tool.get("available") and not urls:
        lines.append(
            "_Katana was disabled for this run or is not installed, so no "
            "Katana crawl data was produced. Native crawler results are in "
            "the Crawl section._"
        )
        lines.append("")

    lines.append("### Discovered URLs")
    lines.append("")
    lines.extend(_table(
        ["URL", "Status", "Method", "Content-Type", "Source", "Technologies"],
        [
            (
                item.get("url"), item.get("status"), item.get("method"),
                item.get("content_type"), item.get("source"),
                ", ".join(item.get("technologies") or []),
            )
            for item in urls
        ],
    ))

    lines.append("### Notes")
    lines.append("")
    lines.append("- Katana output was re-validated against scope; "
                 "out-of-scope URLs were dropped.")
    lines.append("- Katana is enrichment; the native crawler remains "
                 "canonical for page-to-script mapping.")
    lines.append("- No JavaScript was executed and no form was submitted.")
    lines.append("")


def render_katana_report(report: dict[str, Any]) -> str:
    """Render the Katana results standalone (wrapper around the section)."""
    lines: list[str] = []
    _tool_target_header(lines, "ReconX Katana Report", report)
    _katana_section(lines, report)
    return "\n".join(lines)


def _jsluice_section(lines: list[str], report: dict[str, Any]) -> None:
    """Append the complete jsluice section to the main report lines."""
    tool = (report.get("tools") or {}).get("jsluice") or {}
    stats = tool.get("stats") or {}
    endpoints = tool.get("endpoints") or []
    findings = tool.get("secret_findings") or []

    _section(lines, "jsluice")
    if tool.get("available"):
        lines.append("- Engine: **used**")
    else:
        lines.append("- Engine: **not used**")
    lines.append(f"- Files analyzed: {stats.get('files', 0)}")
    lines.append(f"- URL records parsed: {stats.get('url_records', 0)}")
    lines.append(f"- Endpoints: {stats.get('endpoints', 0)}")
    lines.append(
        f"- Secret indicators: {stats.get('secrets', 0)} (redacted)"
    )
    lines.append(
        f"- Out-of-scope URLs dropped: {stats.get('out_of_scope', 0)}"
    )
    lines.append(f"- Malformed output lines: {stats.get('malformed', 0)}")
    if tool.get("partial"):
        lines.append("- Partial output: **yes**")
    error = tool.get("error")
    if error:
        lines.append(f"- Error: `{_md(error)}`")
    if tool.get("detail"):
        lines.append(f"- Detail: {_md(tool.get('detail'))}")
    lines.append("")

    if not tool.get("available"):
        reason = {
            "JSLUICE_NOT_FOUND": "jsluice is not installed",
            "NOT_RUN": "jsluice was disabled for this run",
            "NO_JAVASCRIPT": "no JavaScript resources were available",
        }.get(str(error), "jsluice did not run")
        lines.append(
            f"_{_md(reason).capitalize()}, so no jsluice data was produced._"
        )
        lines.append("")

    lines.append("### Endpoints discovered by jsluice")
    lines.append("")
    lines.extend(_table(
        ["Endpoint", "Methods", "Kind", "Confidence", "Dynamic", "Source"],
        [
            (
                item.get("value"), ", ".join(item.get("methods") or []),
                item.get("kind"), item.get("confidence"),
                "yes" if item.get("dynamic") else "no",
                _tool_source(item),
            )
            for item in endpoints
        ],
    ))

    lines.append("### Secret indicators from jsluice (redacted)")
    lines.append("")
    lines.extend(_table(
        ["Kind", "Type", "Confidence", "Value (redacted)", "Source"],
        [
            (
                item.get("kind"), item.get("type"), item.get("confidence"),
                item.get("value"),
                _sources(item),
            )
            for item in findings
        ],
    ))

    lines.append("### Notes")
    lines.append("")
    lines.append("- Only locally downloaded JavaScript was analyzed.")
    lines.append("- Secret values are redacted and were never validated "
                 "against a provider.")
    lines.append("- Findings are evidence; no exploitation was attempted.")
    lines.append("")


def render_jsluice_report(report: dict[str, Any]) -> str:
    """Render the jsluice results standalone (wrapper around the section)."""
    lines: list[str] = []
    _tool_target_header(lines, "ReconX jsluice Report", report)
    _jsluice_section(lines, report)
    return "\n".join(lines)

