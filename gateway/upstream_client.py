
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.types import CallToolResult, Tool


async def list_upstream_tools(
    server: StdioServerParameters,
) -> list[Tool]:
    """
    Connect to an upstream MCP server and discover its tools.

    Supports paginated tool discovery.
    The connection is automatically closed after discovery.
    """

    discovered_tools: list[Tool] = []
    cursor: str | None = None
    seen_cursors: set[str] = set()

    async with stdio_client(server) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()

            while True:
                result = await session.list_tools(cursor=cursor)

                discovered_tools.extend(result.tools)

                next_cursor = result.nextCursor

                if not next_cursor:
                    break

                if next_cursor in seen_cursors:
                    raise RuntimeError(
                        "Upstream MCP server returned a repeated "
                        "pagination cursor."
                    )

                seen_cursors.add(next_cursor)
                cursor = next_cursor

    return discovered_tools


async def call_upstream_tool(
    server: StdioServerParameters,
    tool_name: str,
    arguments: dict[str, Any],
) -> CallToolResult:
    """
    Invoke a tool on an upstream MCP server.

    Returns the original MCP result so callers can inspect
    text, structured content, and error status.
    """

    if not tool_name or not tool_name.strip():
        raise ValueError("A tool name is required.")

    if not isinstance(arguments, dict):
        raise TypeError("Tool arguments must be a dictionary.")

    async with stdio_client(server) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()

            result = await session.call_tool(
                tool_name,
                arguments,
            )

            return result
