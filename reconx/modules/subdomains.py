
import json
import logging
import subprocess
import urllib.error
import urllib.request
from pathlib import Path
from typing import TYPE_CHECKING, Optional

if TYPE_CHECKING:
    from reconx.utils.execution_status import ModuleExecutionTracker

logger = logging.getLogger(__name__)


def fetch_crtsh_subdomains(target):
    """
    Collect subdomains from crt.sh Certificate Transparency logs.

    Returns a set of hostnames under target. Raises on network/parse
    errors so the caller can mark the source as failed.
    """

    url = f"https://crt.sh/?q=%25.{target}&output=json"
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "reconx"}
    )

    with urllib.request.urlopen(request, timeout=120) as response:
        entries = json.loads(
            response.read().decode("utf-8", errors="ignore")
        )

    names = set()

    for entry in entries:

        raw_names = [
            entry.get("common_name", ""),
            entry.get("name_value", "")
        ]

        for raw in raw_names:

            for name in raw.splitlines():

                name = name.strip().lower().rstrip(".")

                if name.startswith("*."):
                    name = name[2:]

                if not name or " " in name or "*" in name:
                    continue

                if "." not in name:
                    continue

                if name == target or name.endswith("." + target):
                    names.add(name)

    return names


def run_subdomain_enum(
    target,
    status_callback=None,
    output_dir=None,
    execution_tracker: Optional["ModuleExecutionTracker"] = None,
):

    subdomains = set()

    if output_dir is None:
        output_dir = Path("output") / target / "subdomains"
    else:
        output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    subfinder_file = output_dir / "subfinder.txt"
    assetfinder_file = output_dir / "assetfinder.txt"
    crtsh_file = output_dir / "crtsh.txt"
    merged_file = output_dir / "all_subdomains.txt"

    def update_status(tool, state):
        if status_callback:
            status_callback(tool, state)
        else:
            logger.info("%s: %s", tool, state)

    failed_sources: list[str] = []

    def tracker_start(name):
        if execution_tracker is not None:
            execution_tracker.start(name)

    def tracker_finish(name, status, error=None):
        if execution_tracker is None:
            return
        if status == "COMPLETED":
            execution_tracker.complete(name, error=error)
        elif status == "FAILED":
            execution_tracker.fail(name, error)
        elif status == "PARTIAL":
            execution_tracker.partial(name, error=error)

    tracker_start("subdomain_enum")

    # Subfinder
    tracker_start("subfinder")
    update_status("subfinder", "running")

    try:
        result = subprocess.run(
            ["subfinder", "-d", target, "-silent"],
            capture_output=True,
            text=True,
            check=True,
            timeout=300
        )

        with open(subfinder_file, "w") as f:
            f.write(result.stdout)

        tracker_finish("subfinder", "COMPLETED")
        update_status("subfinder", "completed")

    except (
        subprocess.CalledProcessError,
        subprocess.TimeoutExpired,
        FileNotFoundError
    ) as e:
        failed_sources.append("subfinder")
        tracker_finish("subfinder", "FAILED", e)
        update_status("subfinder", "failed")
        logger.warning("Subfinder error: %s", e)
        # Do not return: assetfinder may still succeed.
        # Remove any stale file so merging never mixes previous runs.
        subfinder_file.unlink(missing_ok=True)

    # Assetfinder
    tracker_start("assetfinder")
    update_status("assetfinder", "running")

    try:
        result = subprocess.run(
            ["assetfinder", "--subs-only", target],
            capture_output=True,
            text=True,
            check=True,
            timeout=300
        )

        with open(assetfinder_file, "w") as f:
            f.write(result.stdout)

        tracker_finish("assetfinder", "COMPLETED")
        update_status("assetfinder", "completed")

    except (
        subprocess.CalledProcessError,
        subprocess.TimeoutExpired,
        FileNotFoundError
    ) as e:
        failed_sources.append("assetfinder")
        tracker_finish("assetfinder", "FAILED", e)
        update_status("assetfinder", "failed")
        logger.warning("Assetfinder error: %s", e)
        # Do not return: keep whatever subfinder found.
        assetfinder_file.unlink(missing_ok=True)

    # crt.sh (Certificate Transparency logs)
    tracker_start("crtsh")
    update_status("crtsh", "running")

    try:
        crtsh_names = fetch_crtsh_subdomains(target)

        with open(crtsh_file, "w") as f:
            f.write("\n".join(sorted(crtsh_names)))
            if crtsh_names:
                f.write("\n")

        tracker_finish("crtsh", "COMPLETED")
        update_status("crtsh", "completed")

    except (
        urllib.error.URLError,
        TimeoutError,
        json.JSONDecodeError,
        OSError
    ) as e:
        failed_sources.append("crtsh")
        tracker_finish("crtsh", "FAILED", e)
        update_status("crtsh", "failed")
        logger.warning("crt.sh error: %s", e)
        crtsh_file.unlink(missing_ok=True)

    # Merge results from whichever tools succeeded
    result_files = [
        tool_file
        for tool_file in (subfinder_file, assetfinder_file, crtsh_file)
        if tool_file.exists()
    ]

    if not result_files:
        logger.error("All subdomain tools failed.")
        tracker_finish("subdomain_enum", "FAILED", "ALL_SOURCES_FAILED")
        merged_file.write_text("", encoding="utf-8")
        return set()

    try:
        with open(merged_file, "w") as output_file:
            subprocess.run(
                ["sort", "-u", *[str(f) for f in result_files]],
                stdout=output_file,
                check=True
            )

    except subprocess.CalledProcessError as e:
        logger.warning("Sorting error: %s", e)
        tracker_finish("subdomain_enum", "FAILED", e)
        return set()

    # Read results
    with open(merged_file, "r") as file:
        subdomains = {
            line.strip()
            for line in file
            if line.strip()
        }

    if failed_sources:
        tracker_finish(
            "subdomain_enum",
            "PARTIAL",
            "PARTIAL_SOURCES: " + ",".join(sorted(failed_sources)),
        )
    else:
        tracker_finish("subdomain_enum", "COMPLETED")

    logger.info("Total unique subdomains: %d", len(subdomains))

    return subdomains
