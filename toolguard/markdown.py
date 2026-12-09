"""Markdown report, e.g. for a pull-request comment or a GitHub Actions job summary.

Tool names, descriptions and evidence are attacker-controlled text. GitHub renders HTML
inside Markdown, so everything taken from a tool definition is escaped: a poisoned
description must not be able to inject links, images or formatting into the report.
"""
from __future__ import annotations

import html

from .checks import reveal
from .scoring import ServerReport

ICON = {"High": "🔴", "Medium": "🟠", "Low": "🟢"}
MAX_EVIDENCE = 160
MD_SPECIAL = "\\`*_[]|!#<>"


def md_escape(text: str) -> str:
    """Make untrusted text inert in GitHub-flavoured Markdown (no HTML, links, images or tables)."""
    text = " ".join(reveal(text).split())  # newlines would break table rows and list items
    text = html.escape(text, quote=False)  # & < >  ->  entities, so no raw HTML survives
    return "".join("\\" + ch if ch in MD_SPECIAL else ch for ch in text)


def to_markdown(reports: list[ServerReport]) -> str:
    high = sum(r.level == "High" for r in reports)
    medium = sum(r.level == "Medium" for r in reports)
    lines = ["## ToolGuard scan", "",
             f"Scanned **{len(reports)}** server(s): {high} High, {medium} Medium, "
             f"{len(reports) - high - medium} Low.", ""]
    for r in reports:
        lines += [f"### {ICON[r.level]} {md_escape(r.name)} (v{md_escape(r.version or '?')}): "
                  f"{r.level} ({r.score:.1f}/10)", "",
                  "| Tool | Risk | Score | Flags |", "|---|---|---|---|"]
        for t in r.tools:
            flags = ", ".join(sorted({f.check for f in t.findings if f.is_flag})) or "-"
            lines.append(f"| {md_escape(t.name)} | {ICON[t.level]} {t.level} | {t.score:.0f} | {md_escape(flags)} |")
        findings = [(t.name, f) for t in r.tools for f in t.findings] + [(f.tool, f) for f in r.notes]
        if findings:
            lines += ["", "<details><summary>Findings</summary>", ""]
            for tool, f in findings:
                lines.append(f"- **{f.severity.upper()}** {md_escape(f.check)} on **{md_escape(tool)}**: "
                             f"{md_escape(f.reason)}")
                if f.evidence:
                    ev = md_escape(f.evidence)
                    lines.append(f"  > {ev if len(ev) <= MAX_EVIDENCE else ev[:MAX_EVIDENCE] + '…'}")
            lines += ["", "</details>"]
        lines.append("")
    return "\n".join(lines)
