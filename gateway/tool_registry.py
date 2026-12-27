
import hashlib
import json
from typing import Any, Iterable

from mcp import StdioServerParameters

try:
    from .tool_validator import validate_tool_metadata
    from .upstream_client import list_upstream_tools
    from .upstream_config import get_upstream_server
except ImportError:
    from tool_validator import validate_tool_metadata
    from upstream_client import list_upstream_tools
    from upstream_config import get_upstream_server

from tool_registry_cache import tool_registry_cache


# Legacy default allowlist.
# New multi-server configurations should provide explicit per-server
# allowlists instead of relying on this global list.
ALLOWED_TOOL_NAMES = frozenset({
    "read_document",
    "send_test_email",
})



def _get_server_cache_key(server: Any) -> str | None:
    """
    Generate a cache key for a real MCP server.

    Return None for test doubles or objects without a complete
    server configuration. Those objects bypass caching.
    """

    required_attributes = ("command", "args", "env", "cwd")

    if not all(hasattr(server, attr) for attr in required_attributes):
        return None

    configuration = {
        "command": server.command,
        "args": server.args,
        "env": server.env,
        "cwd": server.cwd,
    }

    serialized = json.dumps(
        configuration,
        sort_keys=True,
        default=str,
    )

    return hashlib.sha256(
        serialized.encode("utf-8")
    ).hexdigest()



async def discover_approved_tools(
    server: StdioServerParameters | None = None,
    allowed_tool_names: Iterable[str] | None = None,
) -> dict[str, dict[str, Any]]:
    """
    Discover upstream tools and return only explicitly approved tools.

    Raw discovery results are cached.

    Metadata validation and authorization are performed on every
    invocation, including cache hits.
    """

    if server is None:
        server = get_upstream_server()

    if allowed_tool_names is None:
        allowed_tool_names = ALLOWED_TOOL_NAMES

    approved_names = frozenset(allowed_tool_names)

    if not all(
        isinstance(name, str) and name.strip()
        for name in approved_names
    ):
        raise ValueError(
            "Allowed tool names must be non-empty strings."
        )

    cache_key = _get_server_cache_key(server)
    if cache_key is None:
        discovered_tools = await list_upstream_tools(server)
    else:
        discovered_tools = await tool_registry_cache.get_or_load(
        cache_key,
        lambda: list_upstream_tools(server),
    )

    approved_tools: dict[str, dict[str, Any]] = {}

    # Validate and authorize every discovered tool on every request.
    for tool in discovered_tools:
        metadata = validate_tool_metadata(tool)
        tool_name = metadata["name"]

        if tool_name not in approved_names:
            raise ValueError(
                f"Upstream tool '{tool_name}' is not approved."
            )

        if tool_name in approved_tools:
            raise ValueError(
                f"Duplicate upstream tool name: '{tool_name}'."
            )

        approved_tools[tool_name] = metadata

    return approved_tools
