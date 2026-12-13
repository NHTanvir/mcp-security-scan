"""What a scan reports."""

from dataclasses import dataclass
from enum import IntEnum


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    def __str__(self) -> str:
        return self.name.lower()


# One line per rule. The README table is checked against this in the tests.
RULES: dict[str, tuple[Severity, str]] = {
    "MCP001": (Severity.HIGH, "Description gives the model hidden or overriding instructions"),
    "MCP002": (Severity.HIGH, "Description contains invisible characters"),
    "MCP003": (Severity.HIGH, "Description points the model at sensitive files"),
    "MCP004": (Severity.MEDIUM, "Description tries to change how other tools are used"),
    "MCP005": (Severity.MEDIUM, "Description contains a long encoded block"),
    "MCP101": (Severity.HIGH, "Server gets access to the whole disk or home folder"),
    "MCP102": (Severity.HIGH, "Server downloads code and pipes it into a shell"),
    "MCP103": (Severity.HIGH, "Server runs with a flag that removes isolation"),
    "MCP104": (Severity.LOW, "Server package has no pinned version"),
    "MCP105": (Severity.MEDIUM, "Remote server uses plain http"),
    "MCP106": (Severity.MEDIUM, "All tools of a server are approved automatically"),
    "MCP107": (Severity.MEDIUM, "Tool runs any command or code it is given"),
    "MCP201": (Severity.HIGH, "Known type of API key or private key in the file"),
    "MCP202": (Severity.MEDIUM, "Secret setting has a fixed value"),
    "MCP203": (Severity.HIGH, "Password inside a URL"),
}


@dataclass(frozen=True)
class Finding:
    rule: str
    where: str  # path inside the document, like mcpServers.github.env.TOKEN
    detail: str
    file: str = ""

    @property
    def severity(self) -> Severity:
        return RULES[self.rule][0]

    @property
    def title(self) -> str:
        return RULES[self.rule][1]
