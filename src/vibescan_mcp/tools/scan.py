"""Tool: vibescan_scan — Scan a project directory for security issues."""

import json
import os
from pathlib import Path

ALLOWED_ROOTS_ENV = "VIBESCAN_ALLOWED_ROOTS"
MAX_ISSUES = 100


def _allowed_roots() -> list[Path]:
    """Directories that may be scanned: the server's working directory plus VIBESCAN_ALLOWED_ROOTS.

    Some MCP clients start servers in / or the home directory. Those are never
    allowed implicitly; the user has to list them in VIBESCAN_ALLOWED_ROOTS.
    """
    roots = [
        Path(p).expanduser().resolve()
        for p in os.environ.get(ALLOWED_ROOTS_ENV, "").split(os.pathsep)
        if p.strip()
    ]
    cwd = Path.cwd().resolve()
    if cwd not in (Path(cwd.anchor), Path.home().resolve()):
        roots.append(cwd)
    return roots


def run(path: str = ".", min_severity: str = "info") -> str:
    """Run VibeScan on the specified directory and return results as JSON."""
    from vibescan.collector import collect
    from vibescan.models import Severity
    from vibescan.rules import get_all_rules

    # resolve() follows symlinks and "..", so the check sees the real location
    target = Path(path).resolve()
    if not any(target.is_relative_to(root) for root in _allowed_roots()):
        return json.dumps({
            "error": f"Path is outside the allowed directories: {path}. "
            f"The user can allow it by adding it to {ALLOWED_ROOTS_ENV} in the MCP server config."
        })
    if not target.exists():
        return json.dumps({"error": f"Path does not exist: {path}"})
    if not target.is_dir():
        return json.dumps({"error": f"Path is not a directory: {path}"})

    try:
        threshold = Severity(min_severity.lower())
    except ValueError:
        return json.dumps({
            "error": f"Invalid severity '{min_severity}'. Choose from: critical, high, medium, low, info"
        })

    ctx = collect(target)

    all_issues = []
    for rule in get_all_rules():
        all_issues.extend(rule.run(ctx))

    filtered = [i for i in all_issues if i.severity >= threshold]
    filtered.sort(key=lambda i: (-i.severity.rank, i.file, i.line or 0))

    issues_data = []
    for issue in filtered[:MAX_ISSUES]:
        issues_data.append({
            "severity": issue.severity.value,
            "rule": issue.rule_id,
            "file": issue.file,
            "line": issue.line,
            "message": issue.message,
            "fix": issue.fix,
        })

    # Summary by severity
    severity_counts = {}
    for issue in filtered:
        sev = issue.severity.value
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    result = {
        "project_root": str(target),
        "files_scanned": len(ctx.text_files),
        "files_skipped": len(ctx.skipped_files),
        "total_issues": len(filtered),
        "severity_counts": severity_counts,
        "truncated": len(filtered) > MAX_ISSUES,
        "issues": issues_data,
    }

    return json.dumps(result, default=str)
