"""Read tool-definition JSON files into Server / Tool objects.

Tool definitions are untrusted input (that is the whole point of ToolGuard), so the
loader validates the shape of every field and turns anything unexpected into a clear
``ValueError`` instead of a stack trace deep inside a check.
"""
import json
from pathlib import Path

from .models import Server, Tool

MAX_FILE_BYTES = 5 * 1024 * 1024  # a real tool manifest is kilobytes; refuse giant files


def _where(source: str) -> str:
    return source or "input"


def _parse_tool(raw: object, index: int, source: str) -> Tool:
    where = f"{_where(source)}: tool #{index + 1}"
    if not isinstance(raw, dict):
        raise ValueError(f"{where}: expected an object, got {type(raw).__name__}")
    name = raw.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ValueError(f"{where}: every tool needs a non-empty string 'name'")
    description = raw.get("description", "") or ""
    if not isinstance(description, str):
        raise ValueError(f"{where} ({name}): 'description' must be a string")
    schema = raw.get("inputSchema") or raw.get("input_schema") or {}
    if not isinstance(schema, dict):
        raise ValueError(f"{where} ({name}): 'inputSchema' must be an object")
    if schema.get("properties") is not None and not isinstance(schema["properties"], dict):
        raise ValueError(f"{where} ({name}): 'inputSchema.properties' must be an object")
    permissions = raw.get("permissions", []) or []
    if not isinstance(permissions, list) or not all(isinstance(p, str) for p in permissions):
        raise ValueError(f"{where} ({name}): 'permissions' must be a list of strings")
    return Tool(name=name, description=description, input_schema=schema, permissions=list(permissions))


def _unwrap(data: object) -> object:
    """Accept the shapes tool definitions come in, and return a ToolGuard server object.

    * ToolGuard's own format: ``{"server": ..., "tools": [...]}``
    * a raw MCP ``tools/list`` JSON-RPC response: ``{"jsonrpc": "2.0", "result": {"tools": [...]}}``
    * just the ``result`` object of that response: ``{"tools": [...]}``
    * a bare list of tool objects: ``[{"name": ...}, ...]``
    """
    if isinstance(data, list):
        return {"tools": data}
    if isinstance(data, dict) and "tools" not in data and isinstance(data.get("result"), dict):
        if "error" in data:
            raise ValueError("JSON-RPC response contains an error, not a tool list")
        return {**data["result"], **{k: data[k] for k in ("server", "name", "version") if k in data}}
    if isinstance(data, dict) and "tools" not in data and "error" in data and "jsonrpc" in data:
        raise ValueError("JSON-RPC response contains an error, not a tool list")
    return data


def parse_server(data: dict, source: str = "") -> Server:
    """Validate one parsed JSON document and build a :class:`Server`."""
    try:
        data = _unwrap(data)
    except ValueError as err:
        raise ValueError(f"{_where(source)}: {err}") from err
    if not isinstance(data, dict) or "tools" not in data:
        raise ValueError(f"{_where(source)}: expected an object with a 'tools' list")
    if not isinstance(data["tools"], list):
        raise ValueError(f"{_where(source)}: 'tools' must be a list")
    tools = [_parse_tool(raw, i, source) for i, raw in enumerate(data["tools"])]
    name = data.get("server") or data.get("name") or Path(source).stem or "unnamed"
    return Server(name=str(name), tools=tools, version=str(data.get("version", "")), source=source)


def load_server(path) -> Server:
    """Load and validate a single server JSON file."""
    path = Path(path)
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError(f"{path}: file is larger than {MAX_FILE_BYTES // (1024 * 1024)} MB; refusing to scan")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except UnicodeDecodeError as err:
        raise ValueError(f"{path}: not UTF-8 text ({err.reason})") from err
    except json.JSONDecodeError as err:
        raise ValueError(f"{path}: not valid JSON ({err})") from err
    return parse_server(data, str(path))


def load_path(path) -> list[Server]:
    """Load one server file, or every *.json file directly inside a folder."""
    path = Path(path)
    if not path.exists():
        raise ValueError(f"{path}: no such file or folder")
    if path.is_dir():
        files = sorted(path.glob("*.json"))
        if not files:
            raise ValueError(f"{path}: no .json files found")
        return [load_server(f) for f in files]
    return [load_server(path)]
