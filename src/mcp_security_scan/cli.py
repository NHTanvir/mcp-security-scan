"""Scan MCP server configs and tool definitions for security problems."""

import argparse
import json
import sys
from collections.abc import Iterable
from dataclasses import replace
from pathlib import Path

from . import __version__
from .findings import RULES, Finding, Severity
from .scan import ScanError, scan_data, scan_file

# Project files are looked up in the current folder, the rest in the home folder.
PROJECT_FILES = (".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".gemini/settings.json")
USER_FILES = (
    ".claude.json",
    ".cursor/mcp.json",
    ".gemini/settings.json",
    ".config/Claude/claude_desktop_config.json",
    "Library/Application Support/Claude/claude_desktop_config.json",
    "AppData/Roaming/Claude/claude_desktop_config.json",
)


def default_files(user: bool) -> list[Path]:
    found = [Path(name) for name in PROJECT_FILES]
    if user:
        found += [Path.home() / name for name in USER_FILES]
    return [path for path in found if path.is_file()]


def _scan_stdin() -> list[Finding]:
    try:
        return [replace(finding, file="-") for finding in scan_data(json.load(sys.stdin))]
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise ScanError(f"not valid JSON: {error}") from error


def _printable(text: str) -> str:
    """Names come from the scanned file, so they may hold terminal codes."""
    return "".join(char if char.isprintable() else f"\\x{ord(char):02x}" for char in text)


def as_text(findings: Iterable[Finding], scanned: int) -> str:
    lines = []
    current = None
    findings = list(findings)
    for finding in findings:
        if finding.file != current:
            current = finding.file
            lines.append(_printable(current))
        lines.append(f"  {finding.severity!s:6}  {finding.rule}  {_printable(finding.where)}")
        lines.append(f"                  {finding.title}: {_printable(finding.detail)}")
    counts = [f"{sum(f.severity == level for f in findings)} {level!s}" for level in reversed(Severity)]
    summary = ", ".join(counts) if findings else "no problems found"
    return "\n".join([*lines, f"{scanned} file(s) scanned: {summary}"])


def as_json(findings: Iterable[Finding], errors: dict[str, str]) -> str:
    items = [
        {
            "file": finding.file,
            "rule": finding.rule,
            "severity": str(finding.severity),
            "where": finding.where,
            "title": finding.title,
            "detail": finding.detail,
        }
        for finding in findings
    ]
    return json.dumps({"schema_version": 1, "findings": items, "errors": errors}, indent=2)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="mcp-security-scan", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument(
        "files", nargs="*", help="JSON files, or - for stdin (default: configs in this folder)"
    )
    parser.add_argument("--user", action="store_true", help="also scan the configs in your home folder")
    parser.add_argument("--format", choices=["text", "json"], default="text")
    parser.add_argument(
        "--fail-on",
        choices=["low", "medium", "high", "never"],
        default="low",
        help="lowest level that exits with 1",
    )
    parser.add_argument(
        "--ignore", action="append", default=[], metavar="RULE", help="skip a rule (repeatable)"
    )
    parser.add_argument("--rules", action="store_true", help="list all rules")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.rules:
        for rule, (severity, title) in RULES.items():
            print(f"{rule}  {severity!s:6}  {title}")
        return 0
    ignored = {rule.upper() for rule in args.ignore}
    if unknown := ignored - RULES.keys():
        parser.error(f"unknown rule: {', '.join(sorted(unknown))}")
    files = list(args.files)
    if args.user or not files:
        files += [str(path) for path in default_files(args.user)]
    if not files:
        print("error: no MCP config found here, name a file or use --user", file=sys.stderr)
        return 2

    findings: list[Finding] = []
    errors: dict[str, str] = {}
    files = list(dict.fromkeys(files))
    for path in files:
        try:
            found = _scan_stdin() if path == "-" else scan_file(path)
        except ScanError as error:
            # A broken file must not hide the problems in the others.
            errors[path] = str(error)
            continue
        findings += [finding for finding in found if finding.rule not in ignored]

    if args.format == "json":
        print(as_json(findings, errors))
    elif len(errors) < len(files):
        print(as_text(findings, len(files) - len(errors)))
    for path, message in errors.items():
        print(f"error: {_printable(path)}: {message}", file=sys.stderr)
    if errors:
        return 2
    if args.fail_on == "never":
        return 0
    return int(any(finding.severity >= Severity[args.fail_on.upper()] for finding in findings))


if __name__ == "__main__":
    sys.exit(main())
