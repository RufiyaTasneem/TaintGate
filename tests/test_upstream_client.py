
import sys
from pathlib import Path

import pytest
from mcp import StdioServerParameters

from gateway.upstream_client import (
    list_upstream_tools,
    call_upstream_tool,
)


SERVER_FILE = (
    Path(__file__).resolve().parents[1]
    / "gateway"
    / "mock_server.py"
)


def get_server():
    return StdioServerParameters(
        command=sys.executable,
        args=[str(SERVER_FILE)],
    )


@pytest.mark.asyncio
async def test_list_upstream_tools_discovers_tools():
    tools = await list_upstream_tools(get_server())

    tool_names = {tool.name for tool in tools}

    assert "read_document" in tool_names
    assert "send_test_email" in tool_names


@pytest.mark.asyncio
async def test_call_upstream_tool_reads_document():
    result = await call_upstream_tool(
        get_server(),
        "read_document",
        {"document_name": "meeting_notes.txt"},
    )

    assert result.isError is not True
    assert "Friday at 10 AM" in result.content[0].text


@pytest.mark.asyncio
async def test_call_upstream_tool_rejects_blank_name():
    with pytest.raises(ValueError):
        await call_upstream_tool(
            get_server(),
            " ",
            {},
        )


@pytest.mark.asyncio
async def test_call_upstream_tool_rejects_non_dictionary_arguments():
    with pytest.raises(TypeError):
        await call_upstream_tool(
            get_server(),
            "read_document",
            None,
        )
