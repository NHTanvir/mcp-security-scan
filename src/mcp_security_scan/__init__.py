"""Scan MCP server configs and tool definitions for security problems."""

from .findings import Finding, Severity
from .scan import ScanError, scan_data, scan_file

__version__ = "0.1.0"
__all__ = ["Finding", "ScanError", "Severity", "scan_data", "scan_file"]
