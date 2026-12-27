
import json
import sys
from pathlib import Path

import pytest

from gateway.upstream_config import (
    MOCK_SERVER_PATH,
    get_upstream_server,
)


def test_default_configuration_uses_mock_server(monkeypatch):
    monkeypatch.delenv("TAINTGATE_UPSTREAM_COMMAND", raising=False)
    monkeypatch.delenv("TAINTGATE_UPSTREAM_ARGS", raising=False)
    monkeypatch.delenv("TAINTGATE_UPSTREAM_ENV", raising=False)

    server = get_upstream_server()

    assert server.command == sys.executable
    assert server.args == [str(MOCK_SERVER_PATH)]
    assert server.env is None


def test_custom_command_and_arguments(monkeypatch):
    monkeypatch.setenv(
        "TAINTGATE_UPSTREAM_COMMAND",
        "custom-mcp-server",
    )
    monkeypatch.setenv(
        "TAINTGATE_UPSTREAM_ARGS",
        json.dumps(["--port", "9000"]),
    )

    server = get_upstream_server()

    assert server.command == "custom-mcp-server"
    assert server.args == ["--port", "9000"]


def test_custom_environment_variables(monkeypatch):
    monkeypatch.setenv(
        "TAINTGATE_UPSTREAM_ENV",
        json.dumps({"API_MODE": "test"}),
    )

    server = get_upstream_server()

    assert server.env == {"API_MODE": "test"}


def test_empty_command_is_rejected(monkeypatch):
    monkeypatch.setenv("TAINTGATE_UPSTREAM_COMMAND", "   ")

    with pytest.raises(ValueError):
        get_upstream_server()


def test_invalid_arguments_json_is_rejected(monkeypatch):
    monkeypatch.setenv(
        "TAINTGATE_UPSTREAM_ARGS",
        "not-json",
    )

    with pytest.raises(ValueError):
        get_upstream_server()


def test_arguments_must_be_a_list(monkeypatch):
    monkeypatch.setenv(
        "TAINTGATE_UPSTREAM_ARGS",
        json.dumps({"argument": "value"}),
    )

    with pytest.raises(ValueError):
        get_upstream_server()


def test_arguments_must_contain_non_empty_strings(monkeypatch):
    monkeypatch.setenv(
        "TAINTGATE_UPSTREAM_ARGS",
        json.dumps(["--port", ""]),
    )

    with pytest.raises(ValueError):
        get_upstream_server()


def test_environment_must_be_a_dictionary(monkeypatch):
    monkeypatch.setenv(
        "TAINTGATE_UPSTREAM_ENV",
        json.dumps(["INVALID"]),
    )

    with pytest.raises(ValueError):
        get_upstream_server()


def test_environment_values_must_be_strings(monkeypatch):
    monkeypatch.setenv(
        "TAINTGATE_UPSTREAM_ENV",
        json.dumps({"PORT": 9000}),
    )

    with pytest.raises(ValueError):
        get_upstream_server()

from gateway.upstream_config import get_upstream_servers


def test_default_servers_configuration(monkeypatch):
    monkeypatch.delenv(
        "TAINTGATE_UPSTREAM_SERVERS",
        raising=False,
    )

    servers = get_upstream_servers()

    assert "default" in servers
    assert servers["default"].command == sys.executable


def test_multiple_server_configurations(monkeypatch):
    config = {
        "files": {
            "command": "python",
            "args": ["files_server.py"],
        },
        "database": {
            "command": "python",
            "args": ["database_server.py"],
            "env": {"MODE": "readonly"},
        },
    }

    monkeypatch.setenv(
        "TAINTGATE_UPSTREAM_SERVERS",
        json.dumps(config),
    )

    servers = get_upstream_servers()

    assert set(servers) == {"files", "database"}
    assert servers["files"].args == ["files_server.py"]
    assert servers["database"].args == ["database_server.py"]
    assert servers["database"].env == {"MODE": "readonly"}


def test_empty_server_configuration_is_rejected(monkeypatch):
    monkeypatch.setenv(
        "TAINTGATE_UPSTREAM_SERVERS",
        json.dumps({}),
    )

    with pytest.raises(ValueError):
        get_upstream_servers()


def test_invalid_server_name_is_rejected(monkeypatch):
    config = {
        " ": {
            "command": "python",
            "args": ["server.py"],
        }
    }

    monkeypatch.setenv(
        "TAINTGATE_UPSTREAM_SERVERS",
        json.dumps(config),
    )

    with pytest.raises(ValueError):
        get_upstream_servers()


def test_missing_server_command_is_rejected(monkeypatch):
    config = {
        "files": {
            "args": ["files_server.py"],
        }
    }

    monkeypatch.setenv(
        "TAINTGATE_UPSTREAM_SERVERS",
        json.dumps(config),
    )

    with pytest.raises(ValueError):
        get_upstream_servers()


def test_invalid_server_entry_is_rejected(monkeypatch):
    config = {
        "files": "not-an-object",
    }

    monkeypatch.setenv(
        "TAINTGATE_UPSTREAM_SERVERS",
        json.dumps(config),
    )

    with pytest.raises(ValueError):
        get_upstream_servers()
def test_get_upstream_tool_allowlists_for_multiple_servers(monkeypatch):
    from gateway.upstream_config import get_upstream_tool_allowlists

    monkeypatch.setenv(
        "TAINTGATE_UPSTREAM_SERVERS",
        json.dumps({
            "files": {
                "command": "python",
                "tools": ["read_file", "search_files"],
            },
            "database": {
                "command": "python",
                "tools": ["read_record"],
            },
        }),
    )

    result = get_upstream_tool_allowlists()

    assert result["files"] == frozenset({
        "read_file",
        "search_files",
    })
    assert result["database"] == frozenset({"read_record"})


def test_get_upstream_tool_allowlists_rejects_missing_tools(monkeypatch):
    from gateway.upstream_config import get_upstream_tool_allowlists

    monkeypatch.setenv(
        "TAINTGATE_UPSTREAM_SERVERS",
        json.dumps({"files": {"command": "python"}}),
    )

    with pytest.raises(ValueError, match="tools"):
        get_upstream_tool_allowlists()


def test_get_upstream_tool_allowlists_rejects_empty_tools(monkeypatch):
    from gateway.upstream_config import get_upstream_tool_allowlists

    monkeypatch.setenv(
        "TAINTGATE_UPSTREAM_SERVERS",
        json.dumps({
            "files": {
                "command": "python",
                "tools": [],
            },
        }),
    )

    with pytest.raises(ValueError, match="tools"):
        get_upstream_tool_allowlists()


def test_get_upstream_tool_allowlists_rejects_invalid_names(monkeypatch):
    from gateway.upstream_config import get_upstream_tool_allowlists

    monkeypatch.setenv(
        "TAINTGATE_UPSTREAM_SERVERS",
        json.dumps({
            "files": {
                "command": "python",
                "tools": ["read_file", 123],
            },
        }),
    )

    with pytest.raises(ValueError, match="tool names"):
        get_upstream_tool_allowlists()


def test_get_upstream_tool_allowlists_rejects_duplicates(monkeypatch):
    from gateway.upstream_config import get_upstream_tool_allowlists

    monkeypatch.setenv(
        "TAINTGATE_UPSTREAM_SERVERS",
        json.dumps({
            "files": {
                "command": "python",
                "tools": ["read_file", "read_file"],
            },
        }),
    )

    with pytest.raises(ValueError, match="duplicate"):
        get_upstream_tool_allowlists()
def test_get_upstream_tool_allowlists_uses_default_fallback(monkeypatch):
    from gateway.upstream_config import get_upstream_tool_allowlists

    monkeypatch.delenv(
        "TAINTGATE_UPSTREAM_SERVERS",
        raising=False,
    )

    result = get_upstream_tool_allowlists()

    assert result == {
        "default": frozenset({
            "read_document",
            "send_test_email",
        }),
    }