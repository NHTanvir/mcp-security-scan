"""Rules for secrets. Values are never printed in full."""

import re
from collections.abc import Iterator

from .findings import Finding

_KNOWN = {
    "Anthropic key": r"sk-ant-[\w-]{20,}",
    "OpenAI key": r"sk-(?!ant-)(?:proj-|svcacct-)?[\w-]{20,}",
    "GitHub token": r"gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{40,}",
    "GitLab token": r"glpat-[\w-]{20,}",
    "AWS access key": r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",
    "Google API key": r"AIza[\w-]{35}",
    "Slack token": r"xox[abprs]-[\w-]{10,}",
    "Stripe live key": r"[rs]k_live_[A-Za-z0-9]{16,}",
    "npm token": r"npm_[A-Za-z0-9]{36}",
    "Private key": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
}
KNOWN = {name: re.compile(pattern) for name, pattern in _KNOWN.items()}
_NAME = re.compile(
    r"(api[_-]?key|secret|token|passw(or)?d|credential|private[_-]?key|^authorization$)", re.IGNORECASE
)
# ${VAR}, $VAR, ${input:x}, %VAR%, {{x}}, <your-key>: filled in later, so no secret
_PLACEHOLDER = re.compile(r"\$\{[^}]+\}|\$\w+|%\w+%|\{\{.+?\}\}|<[^>]+>")
_DUMMY = re.compile(
    r"^(x+|\*+|\.+|changeme|example|placeholder|your[\w -]*|todo|true|false|\d{0,5})$", re.IGNORECASE
)
_URL_PASSWORD = re.compile(r"\b[a-z][a-z0-9+.-]*://[^/\s:@]*:([^/\s@]+)@", re.IGNORECASE)


def mask(value: str) -> str:
    return f"{value[:4]}... ({len(value)} characters)" if len(value) >= 12 else f"{len(value)} characters"


def check_value(name: str, value: str, where: str) -> Iterator[Finding]:
    """Check one setting. At most one finding, the most exact one."""
    for kind, pattern in KNOWN.items():
        if match := pattern.search(value):
            yield Finding("MCP201", where, f"{kind}: {mask(match.group())}")
            return
    if (match := _URL_PASSWORD.search(value)) and not _PLACEHOLDER.search(match.group(1)):
        yield Finding("MCP203", where, mask(match.group(1)))
        return
    if _NAME.search(name):
        rest = _PLACEHOLDER.sub(
            "", re.sub(r"^(bearer|basic|token)\s+", "", value.strip(), flags=re.IGNORECASE)
        ).strip()
        # a path or a file name is where the secret is kept, not the secret
        is_path = re.search(r"(file|path|dir)$", name, re.IGNORECASE) or re.match(
            r"(~|\.{0,2})/|[A-Za-z]:\\", rest
        )
        if rest and not _DUMMY.match(rest) and not is_path:
            yield Finding("MCP202", where, f"{name} is set to {mask(rest)}")
