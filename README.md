# mcp-security-scan

[![CI](https://github.com/NHTanvir/mcp-security-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/NHTanvir/mcp-security-scan/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

`mcp-security-scan` is a Python CLI that finds prompt injection, broad permissions and hardcoded secrets in MCP server configs and tools.

An MCP server runs on your computer with your rights, and its tool descriptions go straight into the model's context. This tool checks both before you trust a server. It runs offline, starts no server and has no dependencies.

## Install

```bash
pip install git+https://github.com/NHTanvir/mcp-security-scan
```

## Use

```bash
mcp-security-scan                       # MCP configs in this folder
mcp-security-scan --user                # also the ones in your home folder
mcp-security-scan config.json           # one file
some-command | mcp-security-scan -      # JSON from stdin
```

It reads the JSON configs of Claude Code, Claude Desktop, Cursor, VS Code and Gemini CLI.

To check tool descriptions, scan the `tools/list` result of a server. The [MCP Inspector](https://github.com/modelcontextprotocol/inspector) can print it. This starts the server, so check its config first:

```bash
npx @modelcontextprotocol/inspector --cli node server.js --method tools/list | mcp-security-scan -
```

### Example

```console
$ mcp-security-scan examples/risky-config.json
examples/risky-config.json
  high    MCP203  mcpServers.database.env.DATABASE_URL
                  Password inside a URL: not-... (19 characters)
  high    MCP101  mcpServers.files
                  Server gets access to the whole disk or home folder: argument /
  medium  MCP106  mcpServers.remote.alwaysAllow
                  All tools of a server are approved automatically: every tool
  medium  MCP105  mcpServers.remote.url
                  Remote server uses plain http: http://mcp.example.com
  low     MCP104  mcpServers.files
                  Server package has no pinned version: @modelcontextprotocol/server-filesystem can change without notice
1 file(s) scanned: 2 high, 2 medium, 1 low
```

Secrets are never printed in full.

## Use in CI

```yaml
- run: pip install git+https://github.com/NHTanvir/mcp-security-scan@v0.1.0
- run: mcp-security-scan .mcp.json --fail-on medium
```

| Exit code | Meaning |
|---|---|
| 0 | Nothing at or above `--fail-on` (default: `low`) |
| 1 | Problems found |
| 2 | A file could not be read, or wrong options |

`--format json` gives a report for other tools. `--ignore MCP104` skips a rule.

## Rules

| Rule | Level | What it finds |
|---|---|---|
| MCP001 | high | Description gives the model hidden or overriding instructions |
| MCP002 | high | Description contains invisible characters |
| MCP003 | high | Description points the model at sensitive files |
| MCP004 | medium | Description tries to change how other tools are used |
| MCP005 | medium | Description contains a long encoded block |
| MCP101 | high | Server gets access to the whole disk or home folder |
| MCP102 | high | Server downloads code and pipes it into a shell |
| MCP103 | high | Server runs with a flag that removes isolation |
| MCP104 | low | Server package has no pinned version |
| MCP105 | medium | Remote server uses plain http |
| MCP106 | medium | All tools of a server are approved automatically |
| MCP107 | medium | Tool runs any command or code it is given |
| MCP201 | high | Known type of API key or private key in the file |
| MCP202 | medium | Secret setting has a fixed value |
| MCP203 | high | Password inside a URL |

## Use from Python

```python
from mcp_security_scan import scan_data

for finding in scan_data({"tools": tools}):
    print(finding.rule, finding.where, finding.detail)
```

## Limits

- The rules look for patterns. A cleverly worded description can pass, and a harmless one can be flagged. No findings does not mean a server is safe.
- It reads text in English only.
- It does not look at the server's code, and can't notice when a server changes its tools later.
- Codex CLI uses TOML, which is not supported yet.

## Contributing

```bash
pip install -e ".[dev]"
pytest && ruff check .
```

## License

MIT
