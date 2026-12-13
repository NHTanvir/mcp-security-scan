"""Find servers and tools in a JSON document and run the rules on them."""

import json
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

from .findings import Finding
from .injection import check_text
from .permissions import check_server, check_tool
from .secrets import check_value


class ScanError(ValueError):
    pass


SERVER_KEYS = ("mcpServers", "mcp_servers", "servers", "context_servers")
_TEXT_KEYS = ("description", "title", "instructions")


def _texts(node: Any, where: str, is_names: bool = False) -> Iterator[tuple[str, str]]:
    """All text the model reads, at any depth of a tool."""
    if isinstance(node, dict):
        for key, value in node.items():
            # inside "properties" the keys are parameter names, not schema words
            if key in _TEXT_KEYS and isinstance(value, str) and not is_names:
                yield value, f"{where}.{key}"
            else:
                yield from _texts(value, f"{where}.{key}", key == "properties" and not is_names)
    elif isinstance(node, list):
        for number, value in enumerate(node):
            yield from _texts(value, f"{where}[{number}]")


def _values(node: Any, where: str, name: str = "") -> Iterator[tuple[str, str, str]]:
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _values(value, f"{where}.{key}", str(key))
    elif isinstance(node, list):
        for number, value in enumerate(node):
            # ["--api-key", "abc"]: the flag names the value after it
            flag = node[number - 1] if number and isinstance(node[number - 1], str) else ""
            yield from _values(value, f"{where}[{number}]", flag if flag.startswith("--") else name)
    elif isinstance(node, str):
        flag, separator, value = node.partition("=")
        if separator and flag.startswith("-"):
            yield flag, value, where
        else:
            yield name, node, where


def _is_tool(node: Any) -> bool:
    return isinstance(node, dict) and isinstance(node.get("name"), str)


def scan_data(data: Any) -> list[Finding]:
    """Scan parsed JSON: a client config, a tools/list result, or both."""
    findings: list[Finding] = []
    matched = False

    def visit(node: Any, where: str) -> None:
        nonlocal matched
        if isinstance(node, list):
            for number, item in enumerate(node):
                visit(item, f"{where}[{number}]")
            return
        if not isinstance(node, dict):
            return
        for key, value in node.items():
            path = f"{where}.{key}" if where else str(key)
            if key in SERVER_KEYS and isinstance(value, dict):
                matched = True
                for name, server in value.items():
                    if isinstance(server, dict):
                        findings.extend(check_server(server, f"{path}.{name}"))
                        for setting, text, place in _values(server, f"{path}.{name}"):
                            findings.extend(check_value(setting, text, place))
            elif key == "tools" and isinstance(value, list):
                matched = True
                _tools(value, path, findings)
            elif key == "instructions" and isinstance(value, str):
                matched = True
                findings.extend(check_text(value, path))
            else:
                visit(value, path)

    if isinstance(data, list) and data and all(_is_tool(item) for item in data):
        matched = True
        _tools(data, "", findings)
    else:
        visit(data, "")
    if not matched:
        raise ScanError("no MCP servers or tools found")
    return sorted(set(findings), key=lambda f: (-f.severity, f.where, f.rule))


def _tools(tools: list[Any], where: str, findings: list[Finding]) -> None:
    for number, tool in enumerate(tools):
        if not _is_tool(tool):
            continue
        place = f"{where}[{number}]({tool['name']})"
        findings.extend(check_tool(tool, place))
        for text, path in _texts(tool, place):
            findings.extend(check_text(text, path))
            findings.extend(check_value("", text, path))


def scan_file(path: str | Path) -> list[Finding]:
    try:
        data = json.loads(Path(path).read_text("utf-8-sig"))
    except OSError as error:
        raise ScanError(error.strerror or str(error)) from error
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise ScanError(f"not valid JSON: {error}") from error
    return [replace(finding, file=str(path)) for finding in scan_data(data)]
