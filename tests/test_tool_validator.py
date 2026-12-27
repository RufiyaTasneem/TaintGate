
from types import SimpleNamespace

import pytest

from gateway.tool_validator import validate_tool_metadata


def make_tool(name="read_document", description="Read a document.", schema=None):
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


def test_valid_tool_metadata():
    result = validate_tool_metadata(make_tool())
    assert result["name"] == "read_document"


def test_valid_email_tool_metadata():
    tool = make_tool(
        name="send_test_email",
        schema={
            "type": "object",
            "properties": {
                "recipient": {"type": "string"},
                "subject": {"type": "string"},
                "body": {"type": "string"},
            },
            "required": ["recipient", "subject", "body"],
        },
    )
    assert validate_tool_metadata(tool)["name"] == "send_test_email"


@pytest.mark.parametrize("name", ["", "   ", None, 123])
def test_invalid_tool_names(name):
    with pytest.raises(ValueError):
        validate_tool_metadata(make_tool(name=name))


def test_tool_name_length():
    with pytest.raises(ValueError):
        validate_tool_metadata(make_tool(name="a" * 129))


def test_invalid_description():
    with pytest.raises(ValueError):
        validate_tool_metadata(make_tool(description=123))


def test_non_dictionary_schema():
    with pytest.raises(ValueError):
        validate_tool_metadata(make_tool(schema=None) if False else SimpleNamespace(
            name="read_document",
            description="Read a document.",
            inputSchema=None,
        ))


def test_schema_must_be_object():
    with pytest.raises(ValueError):
        validate_tool_metadata(make_tool(schema={"type": "string"}))


def test_properties_must_be_dictionary():
    with pytest.raises(ValueError):
        validate_tool_metadata(make_tool(schema={
            "type": "object",
            "properties": [],
        }))


def test_too_many_properties():
    properties = {
        f"field_{i}": {"type": "string"}
        for i in range(51)
    }
    with pytest.raises(ValueError):
        validate_tool_metadata(make_tool(schema={
            "type": "object",
            "properties": properties,
        }))


def test_required_must_be_list():
    with pytest.raises(ValueError):
        validate_tool_metadata(make_tool(schema={
            "type": "object",
            "properties": {},
            "required": "field",
        }))


def test_unknown_required_field():
    with pytest.raises(ValueError):
        validate_tool_metadata(make_tool(schema={
            "type": "object",
            "properties": {},
            "required": ["missing"],
        }))


def test_unsupported_property_type():
    with pytest.raises(ValueError):
        validate_tool_metadata(make_tool(schema={
            "type": "object",
            "properties": {"command": {"type": "object"}},
        }))


def test_invalid_property_schema():
    with pytest.raises(ValueError):
        validate_tool_metadata(make_tool(schema={
            "type": "object",
            "properties": {"document_name": "string"},
        }))


def test_empty_property_name():
    with pytest.raises(ValueError):
        validate_tool_metadata(make_tool(schema={
            "type": "object",
            "properties": {"": {"type": "string"}},
        }))

from gateway.tool_validator import validate_tool_arguments


def test_valid_tool_arguments():
    schema = {
        "type": "object",
        "properties": {
            "document_name": {"type": "string"}
        },
        "required": ["document_name"],
    }

    result = validate_tool_arguments(
        schema,
        {"document_name": "project_update.txt"},
    )

    assert result is None


def test_missing_required_argument():
    schema = {
        "type": "object",
        "properties": {
            "document_name": {"type": "string"}
        },
        "required": ["document_name"],
    }

    with pytest.raises(ValueError):
        validate_tool_arguments(schema, {})


def test_wrong_argument_type():
    schema = {
        "type": "object",
        "properties": {
            "document_name": {"type": "string"}
        },
        "required": ["document_name"],
    }

    with pytest.raises(ValueError):
        validate_tool_arguments(
            schema,
            {"document_name": 123},
        )


def test_unknown_argument():
    schema = {
        "type": "object",
        "properties": {
            "document_name": {"type": "string"}
        },
        "required": ["document_name"],
    }

    with pytest.raises(ValueError):
        validate_tool_arguments(
            schema,
            {
                "document_name": "project_update.txt",
                "unexpected": "value",
            },
        )


def test_missing_optional_argument_is_allowed():
    schema = {
        "type": "object",
        "properties": {
            "document_name": {"type": "string"},
            "format": {"type": "string"},
        },
        "required": ["document_name"],
    }

    assert validate_tool_arguments(
        schema,
        {"document_name": "project_update.txt"},
    ) is None


def test_boolean_is_not_accepted_as_integer():
    schema = {
        "type": "object",
        "properties": {
            "count": {"type": "integer"}
        },
        "required": ["count"],
    }

    with pytest.raises(ValueError):
        validate_tool_arguments(schema, {"count": True})


def test_integer_is_accepted_as_number():
    schema = {
        "type": "object",
        "properties": {
            "amount": {"type": "number"}
        },
        "required": ["amount"],
    }

    assert validate_tool_arguments(
        schema,
        {"amount": 10},
    ) is None
def test_property_type_list_is_rejected():
    with pytest.raises(ValueError):
        validate_tool_metadata(make_tool(schema={
            "type": "object",
            "properties": {
                "command": {"type": ["string", "integer"]}
            },
        }))


def test_duplicate_required_fields_are_rejected():
    with pytest.raises(ValueError):
        validate_tool_metadata(make_tool(schema={
            "type": "object",
            "properties": {
                "document_name": {"type": "string"}
            },
            "required": ["document_name", "document_name"],
        }))


def test_non_string_required_field_is_rejected():
    with pytest.raises(ValueError):
        validate_tool_metadata(make_tool(schema={
            "type": "object",
            "properties": {
                "document_name": {"type": "string"}
            },
            "required": [123],
        }))


def test_null_property_type_is_rejected():
    with pytest.raises(ValueError):
        validate_tool_metadata(make_tool(schema={
            "type": "object",
            "properties": {
                "command": {"type": None}
            },
        }))
def test_non_string_property_name_is_rejected():
    with pytest.raises(ValueError):
        validate_tool_metadata(make_tool(schema={
            "type": "object",
            "properties": {
                123: {"type": "string"}
            },
        }))