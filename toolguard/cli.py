"""Command line interface:  toolguard scan | lock | diff

Exit codes: 0 = below the --fail-on threshold, 1 = at or above it (or, for ``diff``,
the server changed since it was locked), 2 = bad input or usage error.
"""
import argparse
import json
import sys
from pathlib import Path

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from . import __version__
from .checks import reveal
from .loader import load_path
from .lockfile import create_lock, load_lock, save_lock
from .markdown import to_markdown
from .sarif import to_sarif
from .scoring import ServerReport, scan_server

COLORS = {"Low": "green", "Medium": "yellow", "High": "bold red"}
SEV_COLORS = {"low": "green", "medium": "yellow", "high": "red"}
DEFAULT_LOCK = "toolguard.lock.json"
LEVEL_RANK = {"Low": 0, "Medium": 1, "High": 2}
FAIL_ON = {"medium": 1, "high": 2, "never": 99}
console = Console()


def safe(text: str) -> str:
    """Untrusted text (tool names, reasons quoting descriptions) must not be read as Rich markup.

    Without this a tool named e.g. ``[white on white]send_email`` could restyle or hide itself
    in the terminal report. Invisible characters are made visible too.
    """
    return escape(reveal(text))


def print_report(report: ServerReport, only_check: str | None = None) -> None:
    color = COLORS[report.level]
    console.rule(f"[bold]{safe(report.name)}[/bold]  v{safe(report.version or '?')}  -  server risk: "
                 f"[{color}]{report.level}[/{color}] ({report.score:.1f}/10)")
    table = Table(show_header=True, header_style="bold")
    table.add_column("Tool")
    table.add_column("Risk")
    table.add_column("Score", justify="right")
    table.add_column("Flags")
    for t in report.tools:
        flags = sorted({f.check for f in t.findings if f.is_flag})
        table.add_row(safe(t.name), f"[{COLORS[t.level]}]{t.level}[/]", f"{t.score:.0f}", ", ".join(flags) or "-")
    console.print(table)
    for t in report.tools:
        for f in t.findings:
            if only_check and f.check != only_check:
                continue
            c = SEV_COLORS[f.severity]
            console.print(f"  [{c}]{f.severity.upper():6}[/] [bold]{safe(t.name)}[/] {escape('[' + f.check + ']')} {safe(f.reason)}", highlight=False)
            if f.evidence:
                for line in reveal(f.evidence).splitlines():
                    console.print("           > " + line[:200], style="dim", markup=False, highlight=False)
    for f in report.notes:
        console.print(f"  [dim]{f.severity.upper():6} {safe(f.tool)}: {safe(f.reason)}[/dim]")


def should_fail(reports: list[ServerReport], fail_on: str) -> bool:
    """True when any server's risk level is at or above the --fail-on threshold."""
    return any(LEVEL_RANK[r.level] >= FAIL_ON[fail_on] for r in reports)


def _emit(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text + "\n", encoding="utf-8")
        console.print(f"Wrote {output}", highlight=False)
    else:
        print(text)


def cmd_scan(args) -> int:
    lock = load_lock(args.lock) if args.lock else None
    servers = [server for path in args.path for server in load_path(path)]
    reports = [scan_server(s, lock) for s in servers]
    fmt = "json" if args.json else args.format
    if fmt == "json":
        _emit(json.dumps([r.to_dict() for r in reports], indent=2, ensure_ascii=False), args.output)
    elif fmt == "markdown":
        _emit(to_markdown(reports), args.output)
    elif fmt == "sarif":
        _emit(json.dumps(to_sarif(list(zip(servers, reports, strict=True))), indent=2, ensure_ascii=False),
              args.output)
    else:
        for r in reports:
            print_report(r)
        high = sum(r.level == "High" for r in reports)
        console.print(f"\nScanned {len(reports)} server(s): {high} High, "
                      f"{sum(r.level == 'Medium' for r in reports)} Medium, {sum(r.level == 'Low' for r in reports)} Low.")
    return 1 if should_fail(reports, args.fail_on) else 0


def cmd_lock(args) -> int:
    servers = load_path(args.path)
    save_lock(create_lock(servers), args.output)
    console.print(f"Locked {sum(len(s.tools) for s in servers)} tool(s) from {len(servers)} server(s) -> {args.output}")
    return 0


def cmd_diff(args) -> int:
    lock = load_lock(args.lock)
    changed = 0
    for server in load_path(args.path):
        report = scan_server(server, lock)
        findings = [f for t in report.tools for f in t.findings if f.check == "rug_pull"] + report.notes
        if not findings:
            console.print(f"[green]{safe(server.name)}: matches the lockfile[/green]")
            continue
        changed += 1
        console.rule(f"[bold]{safe(server.name)}[/bold] changed since it was locked")
        for f in findings:
            console.print(f"  [{SEV_COLORS[f.severity]}]{f.severity.upper():6}[/] [bold]{safe(f.tool)}[/] {safe(f.reason)}", highlight=False)
            for line in f.evidence.splitlines():
                console.print("      " + line, markup=False, highlight=False)
    return 1 if changed else 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="toolguard", description="Static security scanner for AI-agent tools.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("scan", help="scan tool-definition files and/or folders")
    p.add_argument("path", nargs="+", help="JSON file(s) or folder(s) of tool definitions")
    p.add_argument("--format", choices=["table", "json", "sarif", "markdown"], default="table",
                   help="output format (sarif = SARIF 2.1.0 for code scanning; markdown = PR comment / job summary)")
    p.add_argument("--json", action="store_true", help="shortcut for --format json")
    p.add_argument("-o", "--output", help="write the json/sarif report to this file instead of stdout")
    p.add_argument("--fail-on", choices=list(FAIL_ON), default="high",
                   help="exit 1 if any server is at or above this risk level (default: high)")
    p.add_argument("--lock", help="also compare against this lockfile (check 6, rug pull)")
    p.set_defaults(func=cmd_scan)
    p = sub.add_parser("lock", help="save fingerprints of the current tool definitions")
    p.add_argument("path")
    p.add_argument("-o", "--output", default=DEFAULT_LOCK)
    p.set_defaults(func=cmd_lock)
    p = sub.add_parser("diff", help="show what changed since the lockfile was written")
    p.add_argument("path")
    p.add_argument("--lock", default=DEFAULT_LOCK)
    p.set_defaults(func=cmd_diff)
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, OSError) as err:
        console.print(f"[red]error:[/red] {err}", highlight=False)
        return 2


if __name__ == "__main__":
    sys.exit(main())
