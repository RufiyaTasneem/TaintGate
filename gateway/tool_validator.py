from typing import Any

SUPPORTED_TYPES = {
    "string",
    "integer",
    "number",
    "boolean",
}


def validate_tool_metadata(tool: Any) -> dict:
    """
    Validate metadata received from an upstream MCP server.

    This validates structure only. It does not authorize
    the tool or make its description trustworthy.
    """

    name = getattr(tool, "name", None)
    description = getattr(tool, "description", None)
    schema = getattr(tool, "inputSchema", None)

    if not isinstance(name, str) or not name.strip():
        raise ValueError("Tool name must be a non-empty string.")

    if len(name) > 128:
        raise ValueError("Tool name is too long.")

    if description is not None and not isinstance(description, str):
        raise ValueError("Tool description must be a string.")

    if not isinstance(schema, dict):
        raise ValueError("Tool input schema must be an object.")

    if schema.get("type") != "object":
        raise ValueError("Tool input schema must have type 'object'.")

    properties = schema.get("properties")

    if not isinstance(properties, dict):
        raise ValueError("Tool schema properties must be an object.")

    if len(properties) > 50:
        raise ValueError("Tool schema contains too many properties.")

    required = schema.get("required", [])

    if not isinstance(required, list):
        raise ValueError("Required fields must be a list.")

    if (
    not all(
        isinstance(field, str) and field in properties
        for field in required
    )
    or len(required) != len(set(required))
):
        raise ValueError(
            "Required fields must reference existing properties."
        )

    for field_name, field_schema in properties.items():
        if not isinstance(field_name, str) or not field_name.strip():
            raise ValueError("Property names must be non-empty strings.")

        if not isinstance(field_schema, dict):
            raise ValueError(
                f"Invalid schema for property '{field_name}'."
            )

        field_type = field_schema.get("type")

        if (
    not isinstance(field_type, str)
    or field_type not in SUPPORTED_TYPES
):
            raise ValueError(
                f"Unsupported type for property '{field_name}'."
            )

    return {
        "name": name,
        "description": description or "",
        "inputSchema": schema,
    }

def validate_tool_arguments(
    schema: dict,
    arguments: dict,
) -> None:
    """
    Validate tool arguments against an approved input schema.

    Rejects missing required fields, unknown fields,
    and values with incorrect types.
    """

    if not isinstance(arguments, dict):
        raise ValueError("Tool arguments must be an object.")

    properties = schema.get("properties", {})
    required = schema.get("required", [])

    # Check for missing required arguments.
    missing = [
        field for field in required
        if field not in arguments
    ]

    if missing:
        raise ValueError(
            f"Missing required arguments: {', '.join(missing)}"
        )

    # Reject arguments not declared in the schema.
    unknown = [
        field for field in arguments
        if field not in properties
    ]

    if unknown:
        raise ValueError(
            f"Unknown arguments: {', '.join(unknown)}"
        )

    # Validate the type of each supplied argument.
    for field_name, value in arguments.items():
        expected_type = properties[field_name]["type"]

        valid = False

        if expected_type == "string":
            valid = isinstance(value, str)

        elif expected_type == "integer":
            valid = isinstance(value, int) and not isinstance(value, bool)

        elif expected_type == "number":
            valid = (
                isinstance(value, (int, float))
                and not isinstance(value, bool)
            )

        elif expected_type == "boolean":
            valid = isinstance(value, bool)

        if not valid:
            raise ValueError(
                f"Argument '{field_name}' must be of type "
                f"'{expected_type}'."
            )
