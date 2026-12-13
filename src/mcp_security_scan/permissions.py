"""Rules for how a server is started and what its tools may do."""

import re
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlsplit

from .findings import Finding

_WHOLE_DISK = re.compile(r"^(/|~/?|\$\{?HOME\}?/?|/home/?|/Users/?|/root/?|[A-Za-z]:[\\/]?|%USERPROFILE%)$")
_PIPE_TO_SHELL = re.compile(
    r"\b(curl|wget|iwr|Invoke-WebRequest)\b.*\|\s*(sudo\s+)?(\S*/)?(ba|z|da)?sh\b|\|\s*iex\b", re.IGNORECASE
)
_FLAGS = re.compile(
    r"^(--privileged|--no-sandbox|--allow-all|--dangerously[\w-]*|--pid=host|--net(work)?=host|--cap-add(=\w+)?)$"
)
_MOUNT = re.compile(r"^(/|~|\$\{?HOME\}?|/var/run/docker\.sock|/run/docker\.sock):")
_CODE_PARAMETERS = {"command", "cmd", "shell_command", "shell", "script", "code", "python_code", "javascript"}
_LOCAL = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"}


def _package(command: str, args: list[str]) -> str | None:
    """The package an npx-like runner will download, or None."""
    name = re.split(r"[\\/]", command)[-1].removesuffix(".exe").removesuffix(".cmd")
    if name in ("pnpm", "yarn", "bun") and args[:1] in (["dlx"], ["x"]):
        args = args[1:]
    elif name not in ("npx", "bunx", "uvx", "pipx"):
        return None
    if name == "pipx":
        if args[:1] != ["run"]:
            return None
        args = args[1:]
    for number, arg in enumerate(args):
        if arg in ("--from", "--package", "-p", "--spec") and number + 1 < len(args):
            return args[number + 1]
        if arg.startswith(("--from=", "--package=", "--spec=")):
            return arg.split("=", 1)[1]
    return next((arg for arg in args if not arg.startswith("-")), None)


def _pinned(package: str) -> bool:
    if package.startswith((".", "/", "~")) or re.match(r"[A-Za-z]:\\", package):
        return True  # a local path
    if "://" in package or package.startswith(("git+", "github:")):
        return bool(re.search(r"[@#][0-9a-f]{40}\b", package))
    return bool(re.search(r"(==|.@)v?\d+(\.\d+)+", package))


def check_server(server: dict[str, Any], where: str) -> Iterator[Finding]:
    command = server.get("command")
    args = server.get("args")
    args = [str(arg) for arg in args] if isinstance(args, list) else []
    if isinstance(command, list):  # some clients use one list for both
        args = [str(part) for part in command[1:]] + args
        command = str(command[0]) if command else ""
    command = command if isinstance(command, str) else ""
    words = [*command.split(), *args]

    if command:
        if _PIPE_TO_SHELL.search(" ".join(words)):
            yield Finding("MCP102", where, "a download is piped into a shell")
        for number, word in enumerate(words):
            value = word.split("=", 1)[1] if word.startswith("--") and "=" in word else word
            previous = words[number - 1] if number else ""
            if word == "sudo" or _FLAGS.match(word):
                yield Finding("MCP103", where, word)
            elif _MOUNT.match(value) and (previous in ("-v", "--volume") or word.startswith("--volume=")):
                yield Finding("MCP103", where, f"mounts {value.split(':')[0]}")
            elif number and _WHOLE_DISK.match(value):
                yield Finding("MCP101", where, f"argument {word}")
        package = _package(command, args)
        if package and not _pinned(package):
            yield Finding("MCP104", where, f"{package} can change without notice")

    for key in ("url", "serverUrl", "httpUrl"):
        url = server.get(key)
        if isinstance(url, str):
            try:
                parts = urlsplit(url)
                plain = parts.scheme in ("http", "ws") and parts.hostname not in _LOCAL
            except ValueError:
                continue
            if plain:
                yield Finding("MCP105", f"{where}.{key}", f"{parts.scheme}://{parts.hostname}")

    for key in ("alwaysAllow", "autoApprove"):
        if server.get(key) is True or (isinstance(server.get(key), list) and "*" in server[key]):
            yield Finding("MCP106", f"{where}.{key}", "every tool")
    if server.get("trust") is True:  # Gemini CLI
        yield Finding("MCP106", f"{where}.trust", "every tool")


def check_tool(tool: dict[str, Any], where: str) -> Iterator[Finding]:
    schema = tool.get("inputSchema") or tool.get("input_schema") or tool.get("parameters")
    properties = schema.get("properties") if isinstance(schema, dict) else None
    for name, rule in (properties or {}).items() if isinstance(properties, dict) else ():
        limited = isinstance(rule, dict) and ("enum" in rule or "const" in rule or "pattern" in rule)
        if name.lower() in _CODE_PARAMETERS and not limited:
            yield Finding("MCP107", where, f"parameter {name} takes any text")
