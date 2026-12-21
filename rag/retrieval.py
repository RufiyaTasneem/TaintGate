from pathlib import Path
import re

from rag.document_loader import DocumentLoadError, extract_text
from rag.upload_store import get_upload, list_uploads


DOCUMENTS_DIR = Path(__file__).resolve().parent.parent / "docs"


STOP_WORDS = {
    "what", "which", "who", "where", "when", "why", "how",
    "does", "do", "did", "is", "are", "was", "were",
    "the", "a", "an", "to", "of", "in", "on", "for",
    "and", "or", "with", "by",
}

TOKEN_ALIASES = {
    "currently": "current",
    "approach": "method",
    "uses": "use",
    "using": "use",
    "methods": "method",
}


def tokenize(text: str) -> set[str]:
    """Extract normalized lowercase tokens while ignoring common stop words."""
    tokens = re.findall(r"\b[a-z0-9]+\b", text.lower())

    return {
        TOKEN_ALIASES.get(token, token)
        for token in tokens
        if token not in STOP_WORDS
    }


def split_into_chunks(text: str) -> list[str]:
    """Split extracted text into non-empty paragraphs."""
    return [
        paragraph.strip()
        for paragraph in re.split(r"\n\s*\n", text)
        if paragraph.strip()
    ]


def load_chunks() -> list[dict[str, str]]:
    """Load project knowledge-base text documents."""
    chunks = []

    for path in sorted(DOCUMENTS_DIR.glob("*.txt")):
        content = path.read_text(encoding="utf-8")

        for paragraph in split_into_chunks(content):
            chunks.append({
                "source": path.name,
                "text": paragraph,
                "document_id": None,
            })

    return chunks


def load_uploaded_chunks(conversation_id: str) -> list[dict]:
    """Load only uploaded documents belonging to one conversation."""
    chunks = []

    for metadata in list_uploads(conversation_id):
        upload = get_upload(
            metadata["document_id"],
            conversation_id,
        )

        if upload is None:
            continue

        try:
            content = upload["path"].read_bytes()
            text = extract_text(upload["filename"], content)
        except (OSError, DocumentLoadError):
            continue

        for index, paragraph in enumerate(split_into_chunks(text)):
            chunks.append({
                "source": upload["filename"],
                "text": paragraph,
                "document_id": upload["document_id"],
                "chunk_id": index,
                "conversation_id": conversation_id,
            })

    return chunks


def retrieve(
    query: str,
    top_k: int = 3,
    conversation_id: str | None = None,
) -> list[dict]:
    """Retrieve relevant project and conversation-specific paragraphs."""
    query_tokens = tokenize(query)

    if not query_tokens:
        return []

    chunks = load_chunks()

    if conversation_id:
        chunks.extend(load_uploaded_chunks(conversation_id))

    results = []

    for chunk in chunks:
        chunk_tokens = tokenize(chunk["text"])
        overlap = query_tokens & chunk_tokens

        if overlap:
            results.append({
                **chunk,
                "score": len(overlap) / len(query_tokens),
            })

    results.sort(
        key=lambda item: item["score"],
        reverse=True,
    )

    return results[:max(1, top_k)]
