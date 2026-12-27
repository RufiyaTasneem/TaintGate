from types import SimpleNamespace

import pytest

from gateway import tool_registry


def make_tool(
    name="read_document",
    description="Read a document.",
    schema=None,
):
    if schema is None:
        schema = {
            "type": "object",
            "properties": {
                "document_name": {"type": "string"}
            },
            "required": ["document_name"],
        }

    return SimpleNamespace(
        name=name,
        description=description,
        inputSchema=schema,
    )


@pytest.mark.asyncio
async def test_discovers_approved_tools(monkeypatch):
    tools = [
        make_tool("read_document"),
        make_tool(
            "send_test_email",
            schema={
                "type": "object",
                "properties": {
                    "recipient": {"type": "string"},
                    "subject": {"type": "string"},
                    "body": {"type": "string"},
                },
                "required": ["recipient", "subject", "body"],
            },
        ),
    ]

    async def fake_list_tools(server):
        return tools

    monkeypatch.setattr(
        tool_registry,
        "list_upstream_tools",
        fake_list_tools,
    )

    result = await tool_registry.discover_approved_tools(
        server=object()
    )

    assert set(result) == {
        "read_document",
        "send_test_email",
    }


@pytest.mark.asyncio
async def test_rejects_unknown_tool(monkeypatch):
    async def fake_list_tools(server):
        return [make_tool("delete_database")]

    monkeypatch.setattr(
        tool_registry,
        "list_upstream_tools",
        fake_list_tools,
    )

    with pytest.raises(ValueError, match="not approved"):
        await tool_registry.discover_approved_tools(
            server=object()
        )


@pytest.mark.asyncio
async def test_rejects_invalid_tool_metadata(monkeypatch):
    async def fake_list_tools(server):
        return [make_tool(name="")]

    monkeypatch.setattr(
        tool_registry,
        "list_upstream_tools",
        fake_list_tools,
    )

    with pytest.raises(ValueError, match="Tool name"):
        await tool_registry.discover_approved_tools(
            server=object()
        )


@pytest.mark.asyncio
async def test_rejects_duplicate_tool_names(monkeypatch):
    async def fake_list_tools(server):
        return [
            make_tool("read_document"),
            make_tool("read_document"),
        ]

    monkeypatch.setattr(
        tool_registry,
        "list_upstream_tools",
        fake_list_tools,
    )

    with pytest.raises(ValueError, match="Duplicate"):
        await tool_registry.discover_approved_tools(
            server=object()
        )


@pytest.mark.asyncio
async def test_empty_discovery_returns_empty_registry(monkeypatch):
    async def fake_list_tools(server):
        return []

    monkeypatch.setattr(
        tool_registry,
        "list_upstream_tools",
        fake_list_tools,
    )

    result = await tool_registry.discover_approved_tools(
        server=object()
    )

    assert result == {}


@pytest.mark.asyncio
async def test_uses_configured_server_by_default(monkeypatch):
    expected_server = object()
    received = {}

    monkeypatch.setattr(
        tool_registry,
        "get_upstream_server",
        lambda: expected_server,
    )

    async def fake_list_tools(server):
        received["server"] = server
        return [make_tool()]

    monkeypatch.setattr(
        tool_registry,
        "list_upstream_tools",
        fake_list_tools,
    )

    await tool_registry.discover_approved_tools()

    assert received["server"] is expected_server

@pytest.mark.asyncio
async def test_server_specific_allowlist_accepts_approved_tool(monkeypatch):
    async def fake_list_tools(server):
        return [make_tool("search_files")]

    monkeypatch.setattr(
        tool_registry,
        "list_upstream_tools",
        fake_list_tools,
    )

    result = await tool_registry.discover_approved_tools(
        server=object(),
        allowed_tool_names={"search_files"},
    )

    assert "search_files" in result


@pytest.mark.asyncio
async def test_server_specific_allowlist_rejects_other_server_tool(monkeypatch):
    async def fake_list_tools(server):
        return [make_tool("send_test_email")]

    monkeypatch.setattr(
        tool_registry,
        "list_upstream_tools",
        fake_list_tools,
    )

    with pytest.raises(ValueError, match="not approved"):
        await tool_registry.discover_approved_tools(
            server=object(),
            allowed_tool_names={"read_document"},
        )


@pytest.mark.asyncio
async def test_server_specific_allowlist_rejects_empty_allowlist(monkeypatch):
    async def fake_list_tools(server):
        return [make_tool("read_document")]

    monkeypatch.setattr(
        tool_registry,
        "list_upstream_tools",
        fake_list_tools,
    )

    with pytest.raises(ValueError, match="not approved"):
        await tool_registry.discover_approved_tools(
            server=object(),
            allowed_tool_names=set(),
        )
@pytest.mark.asyncio
async def test_rejects_non_string_allowlist_entries(monkeypatch):
    async def fake_list_tools(server):
        return []

    monkeypatch.setattr(
        tool_registry,
        "list_upstream_tools",
        fake_list_tools,
    )

    with pytest.raises(ValueError, match="Allowed tool names"):
        await tool_registry.discover_approved_tools(
            server=object(),
            allowed_tool_names={"read_document", 123},
        )
@pytest.mark.asyncio
async def test_rejects_blank_allowlist_entries(monkeypatch):
    async def fake_list_tools(server):
        return []

    monkeypatch.setattr(
        tool_registry,
        "list_upstream_tools",
        fake_list_tools,
    )

    with pytest.raises(ValueError, match="Allowed tool names"):
        await tool_registry.discover_approved_tools(
            server=object(),
            allowed_tool_names={"read_document", "   "},
        )
@pytest.mark.asyncio
async def test_rejects_tool_without_input_schema(monkeypatch):
    from types import SimpleNamespace

    async def fake_list_tools(server):
        return [
            SimpleNamespace(
                name="read_document",
                description="Read a document.",
                inputSchema=None,
            )
        ]

    monkeypatch.setattr(
        tool_registry,
        "list_upstream_tools",
        fake_list_tools,
    )

    with pytest.raises(ValueError, match="input schema"):
        await tool_registry.discover_approved_tools(
            server=object(),
        )