import json
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from uuid import UUID, uuid4

from rag.document_loader import extract_text
from taint_registry import TaintRegistry


UPLOADS_DIR = Path(__file__).resolve().parent.parent / "data" / "uploads"
_store_lock = RLock()


def save_upload(
    filename: str,
    content: bytes,
    conversation_id: str,
    registry: TaintRegistry | None = None,
) -> dict:
    """Validate and store an upload with conversation-scoped metadata."""

    if not conversation_id or not conversation_id.strip():
        raise ValueError("A conversation ID is required.")

    # Validate and extract before storing anything.
    extracted_text = extract_text(filename, content)

    document_id = str(uuid4())
    extension = Path(filename).suffix.lower()
    stored_name = f"{document_id}{extension}"

    UPLOADS_DIR.mkdir(parents=True, exist_ok=True)

    metadata = {
        "document_id": document_id,
        "conversation_id": conversation_id,
        "filename": Path(filename).name,
        "stored_name": stored_name,
        "extension": extension,
        "size": len(content),
        "created_at": datetime.now(timezone.utc).isoformat(),
    }

    with _store_lock:
        file_path = UPLOADS_DIR / stored_name
        metadata_path = UPLOADS_DIR / f"{document_id}.json"

        file_path.write_bytes(content)

        try:
            metadata_path.write_text(
                json.dumps(metadata, indent=2),
                encoding="utf-8",
            )
        except Exception:
            file_path.unlink(missing_ok=True)
            raise

    # Register the document only after successful storage.
    if registry is not None:
        registry.register_untrusted(
            extracted_text,
            metadata["filename"],
        )

    return metadata


def get_upload(document_id: str, conversation_id: str) -> dict | None:
    """Return an upload only when it belongs to the requested conversation."""

    try:
        normalized_id = str(UUID(document_id))
    except (ValueError, TypeError, AttributeError):
        return None

    metadata_path = UPLOADS_DIR / f"{normalized_id}.json"

    with _store_lock:
        if not metadata_path.is_file():
            return None

        try:
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

    if metadata.get("conversation_id") != conversation_id:
        return None

    file_path = UPLOADS_DIR / metadata.get("stored_name", "")

    if not file_path.is_file():
        return None

    return {**metadata, "path": file_path}


def list_uploads(conversation_id: str) -> list[dict]:
    """List uploads belonging only to the requested conversation."""

    if not UPLOADS_DIR.is_dir():
        return []

    results = []

    for metadata_path in UPLOADS_DIR.glob("*.json"):
        try:
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue

        if metadata.get("conversation_id") != conversation_id:
            continue

        upload = get_upload(
            metadata.get("document_id", ""),
            conversation_id,
        )

        if upload is not None:
            upload.pop("path", None)
            results.append(upload)

    results.sort(key=lambda item: item["created_at"])
    return results
