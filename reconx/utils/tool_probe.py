"""Non-fatal external-tool discovery for ReconX integrations.

Every ReconX capability that shells out to a third-party binary
(subfinder, assetfinder, httpx, subzy, katana, jsluice) probes the
binary before use: is it on PATH, and what version does it report?
Probing is diagnostic only -- an unknown or unparsable version never
blocks the run, it is recorded so a later parse failure can be
attributed to tool/format drift instead of looking like "no findings".
"""

from __future__ import annotations

import logging
import re
import shutil
import subprocess
from typing import Any, Optional

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
_VERSION_LINE_RE = re.compile(r"(?i)version")
_DIGIT_RE = re.compile(r"\d")
_BARE_VERSION_RE = re.compile(r"^v?\d+\.\d+(?:\.\d+)?(?:[-+].*)?$")

logger = logging.getLogger(__name__)

# Argument spellings tried, in order, for ``<tool> -version`` style
# output.  ProjectDiscovery tools accept ``-version``; others accept
# ``--version``.  A bare ``version`` subcommand is only tried for
# tools known to have one (subzy): for positional-argument tools like
# assetfinder it would otherwise run a real lookup for the domain
# "version".  Tools that accept neither simply yield no version.
VERSION_ARG_CANDIDATES = ("-version", "--version")
VERSION_ARGS_BY_TOOL = {"subzy": ("version", "-version", "--version")}
DEFAULT_PROBE_TIMEOUT = 5.0


def _extract_version(text: str) -> Optional[str]:
    """Pick the version-bearing line out of probe output, if any.

    ProjectDiscovery tools print an ASCII banner plus an
    ``[INF] Current Version: vX.Y.Z`` line (sometimes with ANSI
    colour codes); other tools print a bare version.  Help dumps and
    error lines (e.g. "unknown shorthand flag") carry no usable
    version and yield None.
    """
    plain = _ANSI_RE.sub("", text or "")
    for raw_line in plain.splitlines()[:20]:
        line = raw_line.strip()
        if not line or len(line) > 200:
            continue
        if _VERSION_LINE_RE.search(line) and _DIGIT_RE.search(line):
            return line
        if _BARE_VERSION_RE.match(line):
            return line
    return None


def stderr_tail(text: Any, limit: int = 300) -> str:
    """Collapse captured stderr (str or bytes) to a short one-liner."""
    if not text:
        return ""
    if isinstance(text, bytes):
        text = text.decode("utf-8", errors="replace")
    collapsed = " ".join(str(text).split())
    return collapsed[-limit:] if limit > 0 else collapsed


def probe_tool_version(
    binary: str,
    timeout: float = DEFAULT_PROBE_TIMEOUT,
) -> dict[str, Any]:
    """Return ``{binary, available, version, error}`` for one tool.

    ``available`` is False only when the binary is not on PATH (or
    disappears mid-probe).  ``version`` is the first line of version
    output, or None when the tool does not report one; ``error`` is a
    short code explaining a missing binary, else None.  Never raises.
    """
    result: dict[str, Any] = {
        "binary": binary,
        "available": False,
        "version": None,
        "error": None,
    }
    path = shutil.which(binary)
    if path is None:
        result["error"] = "NOT_FOUND"
        return result
    result["available"] = True

    for arg in VERSION_ARGS_BY_TOOL.get(binary, VERSION_ARG_CANDIDATES):
        try:
            completed = subprocess.run(
                [binary, arg],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
        except Exception as error:  # probing is diagnostic, never fatal
            logger.debug("version probe for %s failed: %s", binary, error)
            continue
        combined = "\n".join(
            part for part in (completed.stdout or "", completed.stderr or "")
            if part
        )
        version = _extract_version(combined)
        if version:
            result["version"] = version[:200]
            break
    return result


def tool_details(probe: Optional[dict[str, Any]]) -> Optional[dict[str, Any]]:
    """Shape a probe result for a tracker entry's ``details`` field."""
    if probe is None:
        return None
    return {
        "binary": probe.get("binary"),
        "available": bool(probe.get("available")),
        "version": probe.get("version"),
        "error": probe.get("error"),
    }
