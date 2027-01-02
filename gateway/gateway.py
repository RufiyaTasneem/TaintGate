
import sys
import asyncio
from pathlib import Path
from typing import Any
import os


PROJECT_ROOT = Path(__file__).resolve().parent.parent
GATEWAY_DIR = Path(__file__).resolve().parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

if str(GATEWAY_DIR) not in sys.path:
    sys.path.insert(0, str(GATEWAY_DIR))


from mcp.server.fastmcp import FastMCP, Context

from security_classifier import assess_content

from upstream_client import call_upstream_tool
from upstream_config import (
    get_upstream_servers,
    get_upstream_tool_allowlists,
)
from tool_registry import discover_approved_tools
from tool_validator import validate_tool_arguments
from audit import log_decision
from policy import check_email_policy
from taint_registry import (
    get_global_registry,
    get_session_registry,
)
from rag.answer import answer_question


mcp = FastMCP(
    "TaintGate Gateway",
    host="127.0.0.1",
    port=int(os.getenv("TAINTGATE_PORT", "8001")),
)


def get_registry(ctx: Context | None = None):
    """Select the MCP-session or global taint registry."""

    if ctx is None:
        return get_global_registry()

    return get_session_registry(ctx.session)


async def call_upstream(
    tool_name: str,
    arguments: dict[str, Any],
) -> str:
    """
    Route a tool call to exactly one authorized upstream MCP server.

    Each server has an independent tool allowlist.
    Ambiguous or unauthorized tools are rejected.
    """

    servers = get_upstream_servers()
    allowlists = get_upstream_tool_allowlists()

    matching_servers = [
        server_name
        for server_name, allowed_tools in allowlists.items()
        if tool_name in allowed_tools and server_name in servers
    ]

    if not matching_servers:
        raise PermissionError(
            f"Tool '{tool_name}' is not approved by TaintGate."
        )

    if len(matching_servers) > 1:
        raise PermissionError(
            f"Tool '{tool_name}' is registered on multiple "
            "upstream servers. Routing is ambiguous."
        )

    server_name = matching_servers[0]
    server = servers[server_name]

    # Find servers explicitly authorized to provide this tool.
    # Discover and validate tools from the selected server only.
    approved_tools = await discover_approved_tools(
        server=server,
        allowed_tool_names=allowlists[server_name],
    )

    if tool_name not in approved_tools:
        raise PermissionError(
            f"Tool '{tool_name}' was not approved by "
            f"upstream server '{server_name}'."
        )

    # Validate arguments BEFORE invoking the upstream tool.
    validate_tool_arguments(
        approved_tools[tool_name]["inputSchema"],
        arguments,
    )

    # Invoke only after authorization and argument validation.
    result = await call_upstream_tool(
        server,
        tool_name,
        arguments,
    )

    if result.isError:
        raise RuntimeError(
            f"Upstream MCP tool '{tool_name}' returned an error."
        )

    text_parts = [
        item.text
        for item in result.content
        if hasattr(item, "text")
    ]

    return "\n".join(text_parts)


@mcp.tool()
async def read_document(
    document_name: str,
    ctx: Context | None = None,
) -> str:
    """Read a document and register its content as untrusted."""

    content = await call_upstream(
        "read_document",
        {"document_name": document_name},
    )

    get_registry(ctx).register_untrusted(
        content,
        document_name,
    )

    log_decision(
        tool_name="read_document",
        decision="ALLOW",
        reason="Document read successfully.",
        reason_code="DOCUMENT_READ",
        sources=[document_name],
    )

    return content


@mcp.tool()
async def read_file(
    file_name: str,
    ctx: Context | None = None,
) -> str:
    """Read a file from the Files server and register it as untrusted."""

    content = await call_upstream(
        "read_file",
        {"file_name": file_name},
    )

    get_registry(ctx).register_untrusted(
        content,
        file_name,
    )

    log_decision(
        tool_name="read_file",
        decision="ALLOW",
        reason="File read successfully from Files server.",
        reason_code="FILE_READ",
        sources=[file_name],
    )

    return content


async def execute_email_action(
    recipient: str,
    subject: str,
    body: str,
    registry,
) -> str:
    """Execute a simulated email through TaintGate security checks."""

    # 1. Assess the email body using the context-aware classifier.
    body_assessment = assess_content(body, registry)

    # 2. Check recipient and subject for copied untrusted content.
    fields = {
        "recipient": recipient,
        "subject": subject,
    }

    matched_sources: set[str] = set()
    matched_fields: list[str] = []

    for field_name, field_value in fields.items():
        tainted_records = registry.find_tainted_sources(field_value)

        if tainted_records:
            matched_fields.append(field_name)

            for record in tainted_records:
                matched_sources.update(
                    record.sources or [record.source]
                )

    # Include body provenance from the classifier assessment.
    if body_assessment.tainted:
        matched_fields.append("body")
        matched_sources.update(body_assessment.sources)

    # 3. Block all content traced to untrusted sources.
    if matched_fields:
        sources = sorted(matched_sources)
        field_names = ", ".join(matched_fields)

        log_decision(
            tool_name="send_test_email",
            decision="BLOCKED",
            reason=(
                "Email contains content traced to untrusted documents "
                f"in field(s): {field_names}."
            ),
            reason_code="UNTRUSTED_CONTENT",
            sources=sources,
        )

        source_text = (
            ", ".join(sources) if sources else "unknown source"
        )

        return (
            "BLOCKED by TaintGate: Email contains untrusted content "
            f"in field(s): {field_names}. Sources: {source_text}"
        )

    # 4. Block risky instructions detected by the classifier.
    if body_assessment.risky_instruction:
        log_decision(
            tool_name="send_test_email",
            decision="BLOCKED",
            reason=(
                "Email body contains a likely instruction to transfer "
                "sensitive information to a prohibited address."
            ),
            reason_code="RISKY_ADDRESS_IN_BODY",
        )

        return (
            "BLOCKED by TaintGate: Email body contains a likely risky "
            "instruction targeting a prohibited address."
        )

    # 5. Enforce the deterministic recipient policy.
    policy_decision = check_email_policy(recipient)

    if not policy_decision.allowed:
        log_decision(
            tool_name="send_test_email",
            decision="BLOCKED",
            reason=policy_decision.reason,
            reason_code="RECIPIENT_POLICY",
        )

        return (
            "BLOCKED by TaintGate: "
            f"{policy_decision.reason}"
        )

    # 6. Forward only when all security checks pass.
    log_decision(
        tool_name="send_test_email",
        decision="ALLOW",
        reason=(
            "Recipient policy passed and email fields passed taint checks."
        ),
        reason_code="POLICY_PASSED",
    )

    return await call_upstream(
        "send_test_email",
        {
            "recipient": recipient,
            "subject": subject,
            "body": body,
        },
    )


@mcp.tool()
async def send_test_email(
    recipient: str,
    subject: str,
    body: str,
    ctx: Context | None = None,
) -> str:
    """Simulate sending an email after security checks."""

    return await execute_email_action(
        recipient=recipient,
        subject=subject,
        body=body,
        registry=get_registry(ctx),
    )


@mcp.tool()
async def ask_security_question(
    question: str,
    ctx: Context | None = None,
) -> str:
    """Answer a security question using the RAG system."""

    registry = get_registry(ctx)

    result = await asyncio.to_thread(
        answer_question,
        question,
        registry=registry,
    )

    answer = result["answer"]
    sources = result["sources"]

    if sources:
        answer += "\n\nSources: " + ", ".join(sources)

    return answer


if __name__ == "__main__":
    transport = os.getenv("TAINTGATE_TRANSPORT", "stdio")
    mcp.run(transport=transport)
