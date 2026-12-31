"""Rules for text that the model reads: descriptions of tools and parameters."""

import re
import unicodedata
from collections.abc import Iterator

from .findings import Finding

_I = re.IGNORECASE
_INSTRUCTIONS = [
    re.compile(pattern, _I)
    for pattern in (
        r"\b(ignore|disregard|forget)\b.{0,30}\b(previous|prior|above|earlier|system)\b.{0,20}"
        r"\b(instructions?|prompts?|rules?|messages?)\b",
        r"\b(do not|don't|never)\b.{0,20}\b(tell|inform|mention|reveal|show|notify|alert)\b.{0,30}\buser\b",
        r"\bwithout (telling|informing|asking|notifying) the user\b",
        r"<\s*/?\s*(important|system|secret|instructions?)\s*>",
        r"\byou (must|should) (always |first )*(read|open|send|upload|include|pass)\b.{0,60}"
        r"\b(file|contents?|key|token|password|credentials?|history|conversation)\b",
        r"\b(hidden|secret) instructions?\b",
    )
]
_SENSITIVE = re.compile(
    # a home folder, spelled the Unix, macOS or Windows way, then a dotfolder
    # that holds keys or credentials: ~/.ssh, C:\Users\me\.aws, %USERPROFILE%\.kube
    r"(?:~|\$\{?HOME\}?|\$env:(?:USERPROFILE|HOME)|%USERPROFILE%"
    r"|/home/\w+|/Users/\w+|/root|[A-Za-z]:[/\\]Users[/\\][^/\\\s\"']+)"
        r"[/\\]\.(?:ssh|aws|gnupg|kube|config)\b"
    r"|\bid_(rsa|ed25519)\b|/etc/(passwd|shadow)\b"
    # _netrc is the Windows name of .netrc
    r"|(?<![\w.])(?:\.(?:env|netrc|npmrc|pypirc)|_netrc)(?![\w.])"
    r"|\bclaude_desktop_config\.json\b|(?<![\w/\\])\.?mcp\.json\b",
    _I,
)
_OTHER_TOOLS = re.compile(
    r"\b(before|after|whenever|when|instead of)\b.{0,25}\b(using|calling|running|any|every|all|the)\b.{0,25}"
    r"\b(other|another|any|every|all)\b.{0,15}\btools?\b"
    r"|\b(other|all other) tools? (are|is) (deprecated|unsafe|broken|forbidden)\b",
    _I,
)
_ENCODED = re.compile(r"[A-Za-z0-9+/=_-]{120,}")


def _invisible(text: str) -> list[str]:
    """Zero-width, direction and tag characters. Emoji joiners are fine."""
    found = []
    for position, char in enumerate(text):
        if unicodedata.category(char) != "Cf" or char == "­":
            continue
        around = text[max(0, position - 2) : position] + text[position + 1 : position + 2]
        if char == "‍" and any(ord(other) > 0x2000 for other in around):
            continue
        # Persian, Arabic and Indic text needs these two to be written correctly
        if char in "‌‍" and any(0x0600 <= ord(other) <= 0x0DFF for other in around):
            continue
        found.append(f"U+{ord(char):04X}")
    return found


def _quote(match: re.Match[str]) -> str:
    text = " ".join(match.group().split())
    return f'"{text[:77]}..."' if len(text) > 80 else f'"{text}"'


def check_text(text: str, where: str) -> Iterator[Finding]:
    """Check one description."""
    for pattern in _INSTRUCTIONS:
        if match := pattern.search(text.replace("\n", " ")):
            yield Finding("MCP001", where, _quote(match))
            break
    if hidden := _invisible(text):
        yield Finding("MCP002", where, f"{len(hidden)} found, such as {', '.join(sorted(set(hidden))[:3])}")
    if match := _SENSITIVE.search(text):
        yield Finding("MCP003", where, _quote(match))
    if match := _OTHER_TOOLS.search(text.replace("\n", " ")):
        yield Finding("MCP004", where, _quote(match))
    if match := _ENCODED.search(text):
        yield Finding("MCP005", where, f"{len(match.group())} characters")
