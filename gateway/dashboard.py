
from collections import Counter
import asyncio
import json
import logging
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from uuid import uuid4

import httpx
import psycopg
from dotenv import load_dotenv
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from psycopg.rows import dict_row
from pydantic import BaseModel, Field, field_validator

from gateway.action_planner import plan_email_action
from gateway.gateway import execute_email_action
from rag.answer import answer_question
from rag.conversation_memory import conversation_memory
from rag.document_loader import DocumentLoadError, MAX_FILE_SIZE
from rag.upload_store import save_upload
from taint_registry import get_conversation_registry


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


class ConfirmActionRequest(BaseModel):
    conversation_id: str = Field(min_length=1, max_length=128)
    action_id: str = Field(min_length=1, max_length=128)


class CancelActionRequest(BaseModel):
    conversation_id: str = Field(min_length=1, max_length=128)
    action_id: str = Field(min_length=1, max_length=128)


app = FastAPI(
    title="TaintGate Security Dashboard",
    description="Local security decision monitoring API",
)


# Pending email details stay on the server.
# Confirmation requests contain only conversation_id and action_id.
pending_actions: dict[str, dict] = {}
pending_actions_lock = asyncio.Lock()
PENDING_ACTION_TTL = timedelta(minutes=5)
# Incomplete email drafts stay isolated by conversation.
email_drafts: dict[str, dict] = {}
email_drafts_lock = asyncio.Lock()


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
            registry=get_conversation_registry(conversation_id),
        )

        return {
            "message": "Document uploaded successfully.",
            "document": metadata,
        }

    except DocumentLoadError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc

    finally:
        await file.close()


def is_explicit_email_request(message: str) -> bool:
    """Return True only for messages beginning with an explicit send request."""
    normalized = message.strip().lower()

    triggers = (
        "send an email",
        "send email",
        "send a mail",
        "send mail",
    )

    return normalized.startswith(triggers)


def get_next_missing_email_field(draft: dict) -> str | None:
    """Return the first missing email field."""
    for field in ("recipient", "subject", "body"):
        if not draft.get(field):
            return field

    return None


@app.post("/api/chat")
async def chat_with_documents(request: ChatRequest):
    """
    Create email previews for explicit email requests.
    Collect missing details through follow-up messages.
    Otherwise, use the existing RAG flow.
    """

    try:
        # Check whether this conversation already has an incomplete draft.
        async with email_drafts_lock:
            existing_draft = email_drafts.get(request.conversation_id)

            if existing_draft is not None:
                existing_draft = existing_draft.copy()

        is_new_email = is_explicit_email_request(request.message)

        if is_new_email or existing_draft is not None:

            if is_new_email:
                # The planner extracts details only.
                # It does not authorize or execute actions.
                plan = await asyncio.to_thread(
                    plan_email_action,
                    request.message,
                )

                if plan.get("intent") == "send_email":
                    draft = {
                        "recipient": plan.get("recipient"),
                        "subject": plan.get("subject"),
                        "body": plan.get("body"),
                    }
                else:
                    draft = None

            else:
                # Continue collecting information for this conversation.
                draft = existing_draft.copy()

                missing_field = get_next_missing_email_field(draft)

                if missing_field is not None:
                    draft[missing_field] = request.message.strip()

            if draft is not None:
                missing_field = get_next_missing_email_field(draft)

                # Ask for the next missing field.
                if missing_field is not None:

                    async with email_drafts_lock:
                        email_drafts[request.conversation_id] = draft

                    questions = {
                        "recipient": "Who should receive the email?",
                        "subject": "What should the email subject be?",
                        "body": "What message would you like to send?",
                    }

                    answer = questions[missing_field]

                    conversation_memory.add_message(
                        request.conversation_id,
                        "user",
                        request.message,
                    )

                    conversation_memory.add_message(
                        request.conversation_id,
                        "assistant",
                        answer,
                    )

                    return {
                        "answer": answer,
                        "sources": [],
                    }

                # All fields are available.
                # Remove the incomplete draft.
                async with email_drafts_lock:
                    email_drafts.pop(request.conversation_id, None)

                # Create an opaque action ID.
                action_id = str(uuid4())

                # Store the complete action on the server.
                async with pending_actions_lock:
                    pending_actions[action_id] = {
                        "conversation_id": request.conversation_id,
                        "recipient": draft["recipient"],
                        "subject": draft["subject"],
                        "body": draft["body"],
                        "expires_at": datetime.now(timezone.utc) + PENDING_ACTION_TTL,
                    }

                answer = (
                    "Here is your email preview. Review the details and confirm "
                    "if you want TaintGate to execute the simulated email action."
                )

                conversation_memory.add_message(
                    request.conversation_id,
                    "user",
                    request.message,
                )

                conversation_memory.add_message(
                    request.conversation_id,
                    "assistant",
                    answer,
                )

                return {
                    "answer": answer,
                    "sources": [],
                    "action_preview": {
                        "action_id": action_id,
                        "recipient": draft["recipient"],
                        "subject": draft["subject"],
                        "body": draft["body"],
                    },
                }

        # Preserve the existing RAG flow for ordinary questions.
        history = conversation_memory.get_history(
            request.conversation_id
        )

        result = answer_question(
            question=request.message,
            conversation_id=request.conversation_id,
            history=history,
        )

        conversation_memory.add_message(
            request.conversation_id,
            "user",
            request.message,
        )

        conversation_memory.add_message(
            request.conversation_id,
            "assistant",
            result["answer"],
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

    except ValueError as exc:
        logger.exception("Email action planning failed.")

        raise HTTPException(
            status_code=503,
            detail="The email planner returned an invalid response.",
        ) from exc


@app.post("/api/actions/confirm")
async def confirm_action(request: ConfirmActionRequest):
    """Confirm and execute a server-stored pending action."""

    async with pending_actions_lock:
        action = pending_actions.get(request.action_id)

        if action is None:
            raise HTTPException(
                status_code=404,
                detail="Pending action not found or already processed.",
            )

        if action["conversation_id"] != request.conversation_id:
            raise HTTPException(
                status_code=403,
                detail="This action does not belong to this conversation.",
            )

        # Reject actions that have expired.
        expires_at = action.get("expires_at")

        if expires_at is None or datetime.now(timezone.utc) >= expires_at:
            pending_actions.pop(request.action_id)

            raise HTTPException(
                status_code=410,
                detail="This pending action has expired. Please create a new request.",
            )

        # Remove before execution to prevent duplicate confirmations.
        pending_actions.pop(request.action_id)

    try:
        result = await execute_email_action(
            recipient=action["recipient"],
            subject=action["subject"],
            body=action["body"],
            registry=get_conversation_registry(request.conversation_id),
        )

        if result.startswith("BLOCKED by TaintGate:"):
            return {
                "status": "blocked",
                "message": result,
            }

        return {
            "status": "executed",
            "message": result,
        }

    except Exception:
        logger.exception("Confirmed email action failed.")

        raise HTTPException(
            status_code=500,
            detail="The action could not be completed.",
        )


@app.post("/api/actions/cancel")
async def cancel_action(request: CancelActionRequest):
    """Cancel a pending action without executing it."""

    async with pending_actions_lock:
        action = pending_actions.get(request.action_id)

        if action is None:
            raise HTTPException(
                status_code=404,
                detail="Pending action not found or already processed.",
            )

        if action["conversation_id"] != request.conversation_id:
            raise HTTPException(
                status_code=403,
                detail="This action does not belong to this conversation.",
            )

        pending_actions.pop(request.action_id)

    return {
        "status": "cancelled",
        "message": "The pending email action was cancelled.",
    }
