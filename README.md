# mcp-security-scan

`mcp-security-scan` is a Python CLI that finds prompt injection, broad permissions and hardcoded secrets in MCP server configs and tools.

```bash
pip install git+https://github.com/NHTanvir/mcp-security-scan
mcp-security-scan .mcp.json
```

It exits with `1` when it finds something, `0` when it doesn't, and `2` when a file can't be read.
