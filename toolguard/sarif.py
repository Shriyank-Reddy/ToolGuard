"""SARIF 2.1.0 output, so ToolGuard findings show up in GitHub code scanning.

SARIF (Static Analysis Results Interchange Format) is the JSON format GitHub, Azure
DevOps and most IDEs read for static-analysis results. Each ToolGuard check becomes
a SARIF *rule*; each medium/high finding becomes a *result* pointing at the line
where the offending tool is defined. Low (informational) findings are included as
``note`` level so they are visible but never fail a build.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from . import __version__
from .models import Finding, Server
from .scoring import ServerReport

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

RULES: dict[str, tuple[str, str]] = {
    # check name -> (rule id, one-line description)
    "hidden_instructions": ("TG001", "Tool text contains instructions aimed at the AI model"),
    "obfuscation": ("TG002", "Tool text hides content (zero-width chars, comments, encoded payloads)"),
    "exfiltration": ("TG003", "A parameter or description is set up to carry data out"),
    "over_permission": ("TG004", "Requested permissions do not fit the tool's stated purpose"),
    "lookalike_names": ("TG005", "Tool name imitates or claims to override another tool"),
    "rug_pull": ("TG006", "Tool definition changed since it was locked"),
}
LEVELS = {"high": "error", "medium": "warning", "low": "note"}
SECURITY_SEVERITY = {"high": "8.0", "medium": "5.0", "low": "2.0"}


def rule_for(check: str) -> tuple[str, str]:
    """Rule id and description for a check (unknown checks get a generic id)."""
    return RULES.get(check, ("TG000", f"ToolGuard check: {check}"))


def _tool_line(source: str, tool_name: str) -> int:
    """Best-effort 1-based line where ``"name": "<tool_name>"`` appears in the file."""
    try:
        text = Path(source).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return 1
    pattern = re.compile(r'"name"\s*:\s*' + re.escape(json.dumps(tool_name)))
    match = pattern.search(text)
    return text.count("\n", 0, match.start()) + 1 if match else 1


def _uri(source: str) -> str:
    path = Path(source)
    try:
        path = path.resolve().relative_to(Path.cwd().resolve())
    except ValueError:
        pass
    return path.as_posix()


def _result(finding: Finding, server: Server) -> dict:
    rule_id, _ = rule_for(finding.check)
    message = f"[{server.name}/{finding.tool}] {finding.reason}"
    return {
        "ruleId": rule_id,
        "level": LEVELS.get(finding.severity, "warning"),
        "message": {"text": message},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": _uri(server.source)},
                "region": {"startLine": _tool_line(server.source, finding.tool)},
            },
            "logicalLocations": [{"name": finding.tool, "fullyQualifiedName": f"{server.name}/{finding.tool}",
                                  "kind": "function"}],
        }],
        "properties": {"check": finding.check, "severity": finding.severity, "location": finding.location},
    }


def to_sarif(pairs: list[tuple[Server, ServerReport]]) -> dict:
    """Build one SARIF log covering every scanned server."""
    results = []
    used: set[str] = set()
    for server, report in pairs:
        for finding in [f for t in report.tools for f in t.findings] + report.notes:
            used.add(finding.check)
            results.append(_result(finding, server))
    rules = []
    for check in sorted(used, key=lambda c: rule_for(c)[0]):
        rule_id, text = rule_for(check)
        worst = "high" if check in ("hidden_instructions", "exfiltration", "rug_pull") else "medium"
        rules.append({
            "id": rule_id,
            "name": check,
            "shortDescription": {"text": text},
            "helpUri": "https://github.com/Shriyank-Reddy/ToolGuard/blob/main/docs/HOW_IT_WORKS.md",
            "properties": {"tags": ["security", "ai-agent", "mcp"], "security-severity": SECURITY_SEVERITY[worst]},
        })
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "ToolGuard", "version": __version__,
                                "informationUri": "https://github.com/Shriyank-Reddy/ToolGuard",
                                "rules": rules}},
            "results": results,
        }],
    }
