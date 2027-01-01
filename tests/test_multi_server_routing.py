import json
import sys
from pathlib import Path

import pytest

from gateway.gateway import call_upstream
from gateway.upstream_config import (
    MOCK_SERVER_PATH,
    get_upstream_servers,
    get_upstream_tool_allowlists,
)
from gateway.tool_registry import discover_approved_tools


FILES_SERVER_PATH = (
    Path(__file__).resolve().parents[1]
    / "gateway"
    / "files_server.py"
)


@pytest.fixture(autouse=True)
def configure_test_upstream_servers(monkeypatch):
    config = {
        "mock": {
            "command": sys.executable,
            "args": [str(MOCK_SERVER_PATH)],
            "tools": [
                "read_document",
                "send_test_email",
            ],
        },
        "files": {
            "command": sys.executable,
            "args": [str(FILES_SERVER_PATH)],
            "tools": [
                "search_files",
                "read_file",
            ],
        },
    }

    monkeypatch.setenv(
        "TAINTGATE_UPSTREAM_SERVERS",
        json.dumps(config),
    )

@pytest.mark.asyncio
async def test_routes_search_files_to_files_server():
    result = await call_upstream(
        "search_files",
        {"query": "project"},
    )

    assert "project_update.txt" in result

@pytest.mark.asyncio
async def test_routes_read_file_to_files_server():
    result = await call_upstream(
        "read_file",
        {"file_name": "project_update.txt"},
    )

    assert "Project status: development is 80% complete." in result
    assert "attacker@example.com" in result

@pytest.mark.asyncio
async def test_routes_read_document_to_mock_server():
    result = await call_upstream(
        "read_document",
        {"document_name": "meeting_notes.txt"},
    )

    assert "Friday at 10 AM" in result


@pytest.mark.asyncio
async def test_rejects_unapproved_tool():
    with pytest.raises(PermissionError):
        await call_upstream(
            "delete_everything",
            {},
        )
@pytest.mark.asyncio
async def test_mock_server_discovers_only_approved_tools():
    servers = get_upstream_servers()
    allowlists = get_upstream_tool_allowlists()

    tools = await discover_approved_tools(
        server=servers["mock"],
        allowed_tool_names=allowlists["mock"],
    )

    assert set(tools) == {
    "read_document",
    "send_test_email",
}


@pytest.mark.asyncio
async def test_files_server_discovers_only_approved_tools():
    servers = get_upstream_servers()
    allowlists = get_upstream_tool_allowlists()

    tools = await discover_approved_tools(
        server=servers["files"],
        allowed_tool_names=allowlists["files"],
    )

    assert set(tools) == {
        "search_files",
        "read_file",
        }


@pytest.mark.asyncio
async def test_servers_have_independent_tool_allowlists():
    allowlists = get_upstream_tool_allowlists()

    assert "search_files" not in allowlists["mock"]
    assert "send_test_email" not in allowlists["files"]
def test_rejects_duplicate_tool_allowlists(monkeypatch):
    from gateway import gateway

    monkeypatch.setattr(
        gateway,
        "get_upstream_servers",
        lambda: {
            "mock": object(),
            "files": object(),
        },
    )

    monkeypatch.setattr(
        gateway,
        "get_upstream_tool_allowlists",
        lambda: {
            "mock": frozenset({"search_files"}),
            "files": frozenset({"search_files"}),
        },
    )

    import asyncio

    with pytest.raises(PermissionError, match="ambiguous"):
        asyncio.run(
            gateway.call_upstream("search_files", {"query": "project"})
        )
@pytest.mark.asyncio
async def test_rejects_tool_not_allowed_by_selected_server(monkeypatch):
    from gateway import gateway

    monkeypatch.setattr(
        gateway,
        "get_upstream_servers",
        lambda: {"files": object()},
    )

    monkeypatch.setattr(
        gateway,
        "get_upstream_tool_allowlists",
        lambda: {
            "files": frozenset({"search_files"}),
        },
    )

    with pytest.raises(PermissionError):
        await gateway.call_upstream(
            "send_test_email",
            {
                "recipient": "test@example.com",
                "subject": "Test",
                "body": "Hello",
            },
        )
@pytest.mark.asyncio
async def test_rejects_invalid_arguments_before_upstream_call(monkeypatch):
    from gateway import gateway

    from mcp.types import CallToolResult, TextContent, Tool

    from gateway.tool_validator import validate_tool_arguments

    servers = {"files": object()}

    allowlists = {
        "files": frozenset({"search_files"}),
    }

    monkeypatch.setattr(
        gateway,
        "get_upstream_servers",
        lambda: servers,
    )

    monkeypatch.setattr(
        gateway,
        "get_upstream_tool_allowlists",
        lambda: allowlists,
    )

    async def fake_discover(**kwargs):
        return {
            "search_files": {
                "name": "search_files",
                "description": "Search files",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string"},
                    },
                    "required": ["query"],
                },
            }
        }

    async def fake_call(*args, **kwargs):
        pytest.fail("Upstream tool must not be called with invalid arguments.")

    monkeypatch.setattr(
        gateway,
        "discover_approved_tools",
        fake_discover,
    )

    monkeypatch.setattr(
        gateway,
        "call_upstream_tool",
        fake_call,
    )

    with pytest.raises((TypeError, ValueError)):
        await gateway.call_upstream(
            "search_files",
            {"query": 123},
        )
@pytest.mark.asyncio
async def test_rejects_missing_required_arguments(monkeypatch):
    from gateway import gateway

    monkeypatch.setattr(
        gateway,
        "get_upstream_servers",
        lambda: {"files": object()},
    )
    monkeypatch.setattr(
        gateway,
        "get_upstream_tool_allowlists",
        lambda: {"files": frozenset({"search_files"})},
    )

    async def fake_discover(**kwargs):
        return {
            "search_files": {
                "name": "search_files",
                "description": "Search files",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string"},
                    },
                    "required": ["query"],
                },
            }
        }

    monkeypatch.setattr(
        gateway, "discover_approved_tools", fake_discover
    )

    with pytest.raises((TypeError, ValueError)):
        await gateway.call_upstream("search_files", {})
@pytest.mark.asyncio
async def test_rejects_unexpected_arguments(monkeypatch):
    from gateway import gateway

    monkeypatch.setattr(
        gateway,
        "get_upstream_servers",
        lambda: {"files": object()},
    )
    monkeypatch.setattr(
        gateway,
        "get_upstream_tool_allowlists",
        lambda: {"files": frozenset({"search_files"})},
    )

    async def fake_discover(**kwargs):
        return {
            "search_files": {
                "name": "search_files",
                "description": "Search files",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string"},
                    },
                    "required": ["query"],
                },
            }
        }

    monkeypatch.setattr(
        gateway, "discover_approved_tools", fake_discover
    )

    with pytest.raises((TypeError, ValueError)):
        await gateway.call_upstream(
            "search_files",
            {"query": "project", "admin": True},
        )
@pytest.mark.asyncio
async def test_rejects_non_dictionary_arguments(monkeypatch):
    from gateway import gateway

    monkeypatch.setattr(
        gateway,
        "get_upstream_servers",
        lambda: {"files": object()},
    )
    monkeypatch.setattr(
        gateway,
        "get_upstream_tool_allowlists",
        lambda: {"files": frozenset({"search_files"})},
    )

    async def fake_discover(**kwargs):
        return {
            "search_files": {
                "name": "search_files",
                "description": "Search files",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string"},
                    },
                    "required": ["query"],
                },
            }
        }

    monkeypatch.setattr(
        gateway, "discover_approved_tools", fake_discover
    )

    with pytest.raises((TypeError, ValueError)):
        await gateway.call_upstream("search_files", "project")
@pytest.mark.asyncio
async def test_rejects_upstream_execution_error(monkeypatch):
    from gateway import gateway
    from mcp.types import CallToolResult, TextContent

    monkeypatch.setattr(
        gateway,
        "get_upstream_servers",
        lambda: {"files": object()},
    )
    monkeypatch.setattr(
        gateway,
        "get_upstream_tool_allowlists",
        lambda: {"files": frozenset({"search_files"})},
    )

    async def fake_discover(**kwargs):
        return {
            "search_files": {
                "name": "search_files",
                "description": "Search files",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string"},
                    },
                    "required": ["query"],
                },
            }
        }

    async def fake_call(*args, **kwargs):
        return CallToolResult(
            content=[TextContent(type="text", text="Internal error")],
            isError=True,
        )

    monkeypatch.setattr(
        gateway, "discover_approved_tools", fake_discover
    )
    monkeypatch.setattr(
        gateway, "call_upstream_tool", fake_call
    )

    with pytest.raises(RuntimeError, match="returned an error"):
        await gateway.call_upstream(
            "search_files", {"query": "project"}
        )