
import json
import os
import sys
from pathlib import Path
from typing import Any

from mcp import StdioServerParameters


MOCK_SERVER_PATH = Path(__file__).resolve().parent / "mock_server.py"


def _load_json_env(
    variable_name: str,
    expected_type: type,
    default: Any,
) -> Any:
    """Load and validate a JSON configuration environment variable."""

    raw_value = os.getenv(variable_name)

    if not raw_value:
        return default

    try:
        value = json.loads(raw_value)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"{variable_name} must contain valid JSON."
        ) from exc

    if not isinstance(value, expected_type):
        raise ValueError(
            f"{variable_name} must contain a "
            f"{expected_type.__name__}."
        )

    return value


def get_upstream_server() -> StdioServerParameters:
    """
    Build upstream MCP server configuration.

    Defaults to the local TaintGate mock server.
    """

    command = os.getenv(
        "TAINTGATE_UPSTREAM_COMMAND",
        sys.executable,
    ).strip()

    if not command:
        raise ValueError(
            "TAINTGATE_UPSTREAM_COMMAND cannot be empty."
        )

    default_args = [str(MOCK_SERVER_PATH)]

    args = _load_json_env(
        "TAINTGATE_UPSTREAM_ARGS",
        list,
        default_args,
    )

    if not all(
        isinstance(arg, str) and arg.strip()
        for arg in args
    ):
        raise ValueError(
            "All upstream arguments must be non-empty strings."
        )

    env = _load_json_env(
        "TAINTGATE_UPSTREAM_ENV",
        dict,
        None,
    )

    if env is not None:
        if not all(
            isinstance(key, str)
            and key.strip()
            and isinstance(value, str)
            for key, value in env.items()
        ):
            raise ValueError(
                "Upstream environment must contain string keys "
                "and string values."
            )

    return StdioServerParameters(
        command=command,
        args=args,
        env=env,
    )

def get_upstream_servers() -> dict[str, StdioServerParameters]:
    """
    Load multiple independently configured upstream MCP servers.

    Falls back to the existing single-server configuration
    when TAINTGATE_UPSTREAM_SERVERS is not provided.
    """

    raw_config = os.getenv("TAINTGATE_UPSTREAM_SERVERS")

    if not raw_config:
        return {
            "default": get_upstream_server(),
        }

    try:
        config = json.loads(raw_config)
    except json.JSONDecodeError as exc:
        raise ValueError(
            "TAINTGATE_UPSTREAM_SERVERS must contain valid JSON."
        ) from exc

    if not isinstance(config, dict) or not config:
        raise ValueError(
            "Upstream servers configuration must be a non-empty object."
        )

    servers: dict[str, StdioServerParameters] = {}

    for server_name, server_config in config.items():

        if (
            not isinstance(server_name, str)
            or not server_name.strip()
        ):
            raise ValueError(
                "Upstream server names must be non-empty strings."
            )

        if not isinstance(server_config, dict):
            raise ValueError(
                f"Configuration for server '{server_name}' "
                "must be an object."
            )

        command = server_config.get("command")

        if not isinstance(command, str) or not command.strip():
            raise ValueError(
                f"Server '{server_name}' requires a valid command."
            )

        args = server_config.get("args", [])

        if not isinstance(args, list) or not all(
            isinstance(arg, str) and arg.strip()
            for arg in args
        ):
            raise ValueError(
                f"Server '{server_name}' has invalid arguments."
            )

        env = server_config.get("env")

        if env is not None:
            if not isinstance(env, dict) or not all(
                isinstance(key, str)
                and key.strip()
                and isinstance(value, str)
                for key, value in env.items()
            ):
                raise ValueError(
                    f"Server '{server_name}' has invalid environment."
                )

        servers[server_name] = StdioServerParameters(
            command=command,
            args=args,
            env=env,
        )

    return servers
def get_upstream_tool_allowlists() -> dict[str, frozenset[str]]:
    """
    Load the explicitly approved tool names for each upstream server.
    """

    raw_config = os.getenv("TAINTGATE_UPSTREAM_SERVERS")

    if not raw_config:
        return {
            "default": frozenset({
                "read_document",
                "send_test_email",
            }),
        }

    try:
        config = json.loads(raw_config)
    except json.JSONDecodeError as exc:
        raise ValueError(
            "TAINTGATE_UPSTREAM_SERVERS must contain valid JSON."
        ) from exc

    if not isinstance(config, dict) or not config:
        raise ValueError(
            "Upstream servers configuration must be a non-empty object."
        )

    allowlists = {}

    for server_name, server_config in config.items():
        if not isinstance(server_config, dict):
            raise ValueError(
                f"Configuration for server '{server_name}' must be an object."
            )

        tools = server_config.get("tools")

        if not isinstance(tools, list) or not tools:
            raise ValueError(
                f"Server '{server_name}' must define a non-empty tools list."
            )

        if not all(
            isinstance(name, str) and name.strip()
            for name in tools
        ):
            raise ValueError(
                f"Server '{server_name}' has invalid tool names."
            )

        if len(tools) != len(set(tools)):
            raise ValueError(
                f"Server '{server_name}' contains duplicate tool names."
            )

        allowlists[server_name] = frozenset(tools)

    return allowlists