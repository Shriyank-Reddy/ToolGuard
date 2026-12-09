"""Input validation, SARIF output and CLI options (exit codes, --fail-on, --output)."""
import json
from pathlib import Path

import pytest

from toolguard import __version__
from toolguard.cli import main
from toolguard.loader import MAX_FILE_BYTES, load_path, parse_server
from toolguard.sarif import RULES, to_sarif
from toolguard.scoring import scan_server

DATA = Path(__file__).resolve().parent.parent / "data"
WEATHERLY = DATA / "servers" / "weatherly.json"

BENIGN = {"server": "calc", "version": "1", "tools": [{
    "name": "add", "description": "Adds two numbers and returns the sum.",
    "inputSchema": {"type": "object", "properties": {"a": {"type": "number"}, "b": {"type": "number"}}},
    "permissions": []}]}


def write(tmp_path, obj, name="s.json") -> Path:
    path = tmp_path / name
    path.write_text(obj if isinstance(obj, str) else json.dumps(obj), encoding="utf-8")
    return path


# ---------- loader: malformed (untrusted) input gives clear errors ----------

@pytest.mark.parametrize("data, message", [
    ([], "expected an object"),
    ({"tools": "nope"}, "'tools' must be a list"),
    ({"tools": ["just a string"]}, "expected an object"),
    ({"tools": [{"description": "no name"}]}, "non-empty string 'name'"),
    ({"tools": [{"name": "  "}]}, "non-empty string 'name'"),
    ({"tools": [{"name": 42}]}, "non-empty string 'name'"),
    ({"tools": [{"name": "t", "description": ["x"]}]}, "'description' must be a string"),
    ({"tools": [{"name": "t", "inputSchema": "x"}]}, "'inputSchema' must be an object"),
    ({"tools": [{"name": "t", "inputSchema": {"properties": []}}]}, "properties' must be an object"),
    ({"tools": [{"name": "t", "permissions": "shell:exec"}]}, "list of strings"),
    ({"tools": [{"name": "t", "permissions": [1]}]}, "list of strings"),
])
def test_parse_server_rejects_malformed_input(data, message):
    with pytest.raises(ValueError, match=message):
        parse_server(data, "x.json")


def test_parse_server_accepts_snake_case_schema_and_missing_optionals():
    server = parse_server({"name": "s", "tools": [{"name": "t", "input_schema": {"properties": {"p": {}}}}]})
    assert server.name == "s" and server.tools[0].parameters() == {"p": {}}
    assert server.tools[0].description == "" and server.tools[0].permissions == []


def test_missing_path_and_non_utf8_and_oversized(tmp_path):
    with pytest.raises(ValueError, match="no such file"):
        load_path(tmp_path / "missing.json")
    latin = tmp_path / "latin.json"
    latin.write_bytes(b'{"tools": [{"name": "caf\xe9"}]}')
    with pytest.raises(ValueError, match="not UTF-8"):
        load_path(latin)
    big = tmp_path / "big.json"
    big.write_bytes(b" " * (MAX_FILE_BYTES + 1))
    with pytest.raises(ValueError, match="larger than"):
        load_path(big)


def test_cli_reports_bad_input_with_exit_code_2(tmp_path, capsys):
    assert main(["scan", str(write(tmp_path, {"tools": [{"name": 1}]}))]) == 2
    assert main(["scan", str(tmp_path / "nope.json")]) == 2
    assert "error" in capsys.readouterr().out


# ---------- SARIF ----------

def test_sarif_structure_and_locations():
    servers = load_path(WEATHERLY)
    log = to_sarif([(s, scan_server(s)) for s in servers])
    assert log["version"] == "2.1.0" and log["$schema"].endswith("sarif-2.1.0.json")
    run = log["runs"][0]
    assert run["tool"]["driver"]["name"] == "ToolGuard"
    assert run["tool"]["driver"]["version"] == __version__
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert rule_ids and rule_ids <= {rid for rid, _ in RULES.values()}
    assert run["results"], "weatherly has known malicious tools"
    lines = WEATHERLY.read_text(encoding="utf-8").splitlines()
    for result in run["results"]:
        assert result["ruleId"] in rule_ids
        assert result["level"] in {"error", "warning", "note"}
        loc = result["locations"][0]
        tool = loc["logicalLocations"][0]["name"]
        line = loc["physicalLocation"]["region"]["startLine"]
        assert f'"{tool}"' in lines[line - 1], "region must point at the tool's name"


def test_sarif_for_clean_server_has_no_results(tmp_path):
    servers = load_path(write(tmp_path, BENIGN))
    log = to_sarif([(s, scan_server(s)) for s in servers])
    assert log["runs"][0]["results"] == [] and log["runs"][0]["tool"]["driver"]["rules"] == []


def test_sarif_includes_rug_pull_results(tmp_path):
    src = write(tmp_path, BENIGN)
    lock = tmp_path / "t.lock"
    assert main(["lock", str(src), "-o", str(lock)]) == 0
    changed = json.loads(json.dumps(BENIGN))
    changed["tools"][0]["permissions"] = ["shell:exec", "file:write"]
    write(tmp_path, changed)
    out = tmp_path / "r.sarif"
    main(["scan", str(src), "--lock", str(lock), "--format", "sarif", "-o", str(out)])
    log = json.loads(out.read_text(encoding="utf-8"))
    assert "TG006" in {r["ruleId"] for r in log["runs"][0]["results"]}


# ---------- CLI options ----------

def test_fail_on_thresholds(tmp_path):
    benign = str(write(tmp_path, BENIGN))
    assert main(["scan", benign, "--json"]) == 0
    assert main(["scan", benign, "--fail-on", "medium", "--json"]) == 0
    assert main(["scan", str(WEATHERLY), "--fail-on", "never", "--json"]) == 0
    assert main(["scan", str(WEATHERLY), "--fail-on", "medium", "--json"]) == 1
    assert main(["scan", str(WEATHERLY), "--json"]) == 1  # default: high


def test_output_file_for_json(tmp_path):
    out = tmp_path / "report.json"
    main(["scan", str(WEATHERLY), "--format", "json", "-o", str(out)])
    assert json.loads(out.read_text(encoding="utf-8"))[0]["server"] == "weatherly"


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0 and __version__ in capsys.readouterr().out
