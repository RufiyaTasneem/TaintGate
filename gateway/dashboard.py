
from collections import Counter
import json
import logging
import os
from pathlib import Path
import httpx
from pydantic import BaseModel, Field, field_validator

from rag.answer import answer_question
import psycopg
from dotenv import load_dotenv
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from psycopg.rows import dict_row

from rag.document_loader import DocumentLoadError, MAX_FILE_SIZE
from rag.upload_store import save_upload


load_dotenv()
logger = logging.getLogger(__name__)
class ChatRequest(BaseModel):
    conversation_id: str = Field(min_length=1, max_length=128)
    message: str = Field(min_length=1, max_length=4000)

    @field_validator("conversation_id", "message")
    @classmethod
    def reject_blank_values(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("This field cannot be blank.")
        return value.strip()
app = FastAPI(
    title="TaintGate Security Dashboard",
    description="Local security decision monitoring API",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

LOG_FILE = (
    Path(__file__).resolve().parent.parent
    / "logs"
    / "decisions.jsonl"
)


def read_decisions_from_jsonl() -> list[dict]:
    """Read valid audit entries from the local JSONL log."""
    if not LOG_FILE.exists():
        return []

    entries = []

    with LOG_FILE.open("r", encoding="utf-8") as file:
        for line in file:
            try:
                entry = json.loads(line)
                if isinstance(entry, dict):
                    entries.append(entry)
            except json.JSONDecodeError:
                continue

    return entries


def read_decisions_from_db() -> list[dict]:
    """Read audit entries from PostgreSQL."""
    database_url = os.getenv("TAINTGATE_DATABASE_URL")
    if not database_url:
        raise RuntimeError("Database URL is not configured.")

    with psycopg.connect(database_url, row_factory=dict_row) as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT timestamp, tool, decision, reason_code, reason, sources
                FROM audit_decisions
                ORDER BY id ASC
                """
            )
            rows = cursor.fetchall()

    entries = []
    for row in rows:
        entry = dict(row)

        # Match the JSONL API format.
        if entry["timestamp"] is not None:
            entry["timestamp"] = entry["timestamp"].isoformat()

        if not isinstance(entry["sources"], list):
            entry["sources"] = []

        entries.append(entry)

    return entries


def read_decisions() -> list[dict]:
    """Prefer PostgreSQL; fall back to JSONL if unavailable."""
    if os.getenv("TAINTGATE_DATABASE_URL"):
        try:
            return read_decisions_from_db()
        except Exception:
            logger.exception(
                "Dashboard database read failed; falling back to JSONL."
            )

    return read_decisions_from_jsonl()


@app.get("/")
def dashboard_info():
    return {
        "name": "TaintGate Security Dashboard",
        "status": "running",
        "docs": "/docs",
    }


@app.get("/api/summary")
def get_summary():
    entries = read_decisions()
    counts = Counter(
        entry.get("decision", "UNKNOWN")
        for entry in entries
    )

    return {
        "total_decisions": len(entries),
        "allowed": counts["ALLOWED"],
        "blocked": counts["BLOCKED"],
    }


@app.get("/api/decisions")
def get_decisions(limit: int = 50):
    entries = read_decisions()
    limit = max(1, min(limit, 200))

    recent_entries = list(reversed(entries[-limit:]))

    # Normalize older audit entries for dashboard compatibility.
    for entry in recent_entries:
        entry.setdefault("reason_code", "GENERAL")
        entry.setdefault("sources", [])

        if not isinstance(entry["sources"], list):
            entry["sources"] = []

    return recent_entries

@app.post("/api/upload")
async def upload_document(
    conversation_id: str = Form(...),
    file: UploadFile = File(...),
):
    """Upload a document for one conversation."""
    if not conversation_id.strip():
        raise HTTPException(
            status_code=400,
            detail="A conversation ID is required.",
        )

    filename = file.filename or ""

    try:
        content = await file.read(MAX_FILE_SIZE + 1)

        if len(content) > MAX_FILE_SIZE:
            raise HTTPException(
                status_code=413,
                detail="File exceeds the 10 MB size limit.",
            )

        metadata = save_upload(
            filename=filename,
            content=content,
            conversation_id=conversation_id,
        )

        return {
            "message": "Document uploaded successfully.",
            "document": metadata,
        }

    except DocumentLoadError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    finally:
        await file.close()
@app.post("/api/chat")
def chat_with_documents(request: ChatRequest):
    """Answer a question using conversation-specific document context."""

    try:
        result = answer_question(
            question=request.message,
            conversation_id=request.conversation_id,
        )

        return {
            "answer": result["answer"],
            "sources": result["sources"],
        }

    except httpx.HTTPError as exc:
        logger.exception("Local Ollama request failed.")
        raise HTTPException(
            status_code=503,
            detail="The local AI model is unavailable. Please check Ollama.",
        ) from exc
