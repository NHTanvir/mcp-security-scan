"""Command line for mcp-security-scan."""

import argparse
import sys

from . import __version__
from .scan import ScanError, scan_file


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcp-security-scan", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("files", nargs="+", help="MCP configs or saved tools/list results (JSON)")
    args = parser.parse_args(argv)
    found = 0
    for path in args.files:
        try:
            findings = scan_file(path)
        except ScanError as error:
            print(f"error: {path}: {error}", file=sys.stderr)
            return 2
        for finding in findings:
            detail = f"{finding.title} ({finding.detail})"
            print(f"{path}: {finding.severity} {finding.rule} {finding.where}: {detail}")
        found += len(findings)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
