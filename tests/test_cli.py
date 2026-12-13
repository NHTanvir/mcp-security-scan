import io
import json
from pathlib import Path

import pytest

from mcp_security_scan.cli import main
from mcp_security_scan.findings import RULES

ROOT = Path(__file__).parent.parent
RISKY, SAFE, POISONED = (
    str(ROOT / "examples" / name) for name in ("risky-config.json", "safe-config.json", "poisoned-tools.json")
)


def test_text(capsys):
    assert main([RISKY, SAFE]) == 1
    out = capsys.readouterr().out
    assert "high    MCP101  mcpServers.files" in out
    assert out.endswith("2 file(s) scanned: 2 high, 2 medium, 1 low\n")
    assert "not-a-real-password" not in out


def test_json(capsys):
    assert main([POISONED, "--format", "json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert [item["rule"] for item in report["findings"]] == ["MCP001", "MCP003"]
    assert report["findings"][0]["where"] == "tools[0](add).description"


def test_exit_codes(capsys):
    assert main([SAFE]) == 0
    assert main([RISKY, "--fail-on", "never"]) == 0
    assert main([RISKY, "--ignore", "mcp101", "--ignore", "MCP203", "--fail-on", "high"]) == 0
    assert main([RISKY, "--ignore", "MCP101", "--fail-on", "high"]) == 1
    with pytest.raises(SystemExit) as error:
        main([RISKY, "--ignore", "MCP999"])
    assert error.value.code == 2


def test_broken_file_does_not_hide_findings(tmp_path, capsys):
    (tmp_path / "bad.json").write_text("{")
    assert main([str(tmp_path / "bad.json"), RISKY]) == 2
    out, err = capsys.readouterr()
    assert "MCP101" in out
    assert "not valid JSON" in err


def test_default_files(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    assert main([]) == 2
    (tmp_path / ".mcp.json").write_text(Path(SAFE).read_text())
    assert main([]) == 0
    (tmp_path / "home/.cursor").mkdir(parents=True)
    (tmp_path / "home/.cursor/mcp.json").write_text(Path(RISKY).read_text())
    assert main([]) == 0
    assert main(["--user"]) == 1


def test_stdin(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO(Path(POISONED).read_text()))
    assert main(["-"]) == 1
    monkeypatch.setattr("sys.stdin", io.StringIO("{"))
    assert main(["-"]) == 2


def test_terminal_codes_are_escaped(tmp_path, capsys):
    path = tmp_path / "a.json"
    path.write_text(json.dumps({"mcpServers": {"x\x1b[2J": {"url": "http://x.example"}}}))
    main([str(path)])
    assert "\x1b" not in capsys.readouterr().out


def test_rules_are_documented(capsys):
    assert main(["--rules"]) == 0
    readme = (ROOT / "README.md").read_text("utf-8")
    for rule, (severity, title) in RULES.items():
        assert f"| {rule} | {severity} | {title} |" in readme
