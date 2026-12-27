from mcp.server.fastmcp import FastMCP

mcp = FastMCP("TaintGate Files Server")


@mcp.tool()
def search_files(query: str) -> str:
    """Search sample files using a harmless mock implementation."""

    files = [
        "project_update.txt",
        "meeting_notes.txt",
        "security_review.txt",
    ]

    matches = [
        filename
        for filename in files
        if query.lower() in filename.lower()
    ]

    if not matches:
        return "No matching files found."

    return "\n".join(matches)


if __name__ == "__main__":
    mcp.run(transport="stdio")