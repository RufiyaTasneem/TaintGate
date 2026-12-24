from fastapi.testclient import TestClient
from datetime import datetime, timedelta, timezone
from gateway.dashboard import app
from datetime import datetime, timedelta, timezone
from fastapi.testclient import TestClient
from gateway.dashboard import app

client = TestClient(app)


def test_chat_returns_generated_answer_and_sources(monkeypatch):
    from gateway import dashboard

    def fake_answer_question(question, conversation_id=None, history=None):
        assert question == "Summarize my document"
        assert conversation_id == "conversation-1"
        assert history == []
        return {
            "answer": "The document discusses prompt injection.",
            "sources": ["security_notes.txt"],
            }

    monkeypatch.setattr(
        dashboard,
        "answer_question",
        fake_answer_question,
    )

    response = client.post(
        "/api/chat",
        json={
            "conversation_id": "conversation-1",
            "message": "Summarize my document",
        },
    )

    assert response.status_code == 200
    assert response.json() == {
        "answer": "The document discusses prompt injection.",
        "sources": ["security_notes.txt"],
    }


def test_chat_rejects_missing_conversation_id():
    response = client.post(
        "/api/chat",
        json={"message": "Hello"},
    )

    assert response.status_code == 422


def test_chat_rejects_missing_message():
    response = client.post(
        "/api/chat",
        json={"conversation_id": "conversation-1"},
    )

    assert response.status_code == 422


def test_chat_rejects_blank_message():
    response = client.post(
        "/api/chat",
        json={
            "conversation_id": "conversation-1",
            "message": "   ",
        },
    )

    assert response.status_code == 422


def test_chat_rejects_blank_conversation_id():
    response = client.post(
        "/api/chat",
        json={
            "conversation_id": "   ",
            "message": "Hello",
        },
    )

    assert response.status_code == 422

def test_chat_remembers_previous_messages(monkeypatch):
    from gateway import dashboard

    conversation_id = "memory-test-conversation"
    dashboard.conversation_memory.clear(conversation_id)

    received_histories = []

    def fake_answer_question(question, conversation_id=None, history=None):
        received_histories.append(history)

        return {
            "answer": f"Answer to: {question}",
            "sources": [],
        }

    monkeypatch.setattr(
        dashboard,
        "answer_question",
        fake_answer_question,
    )

    try:
        # First message: conversation starts empty.
        first_response = client.post(
            "/api/chat",
            json={
                "conversation_id": conversation_id,
                "message": "My name is Roofiya.",
            },
        )

        assert first_response.status_code == 200
        assert received_histories[0] == []

        # Second message: previous exchange should be available.
        second_response = client.post(
            "/api/chat",
            json={
                "conversation_id": conversation_id,
                "message": "What is my name?",
            },
        )

        assert second_response.status_code == 200

        assert received_histories[1] == [
            {
                "role": "user",
                "content": "My name is Roofiya.",
            },
            {
                "role": "assistant",
                "content": "Answer to: My name is Roofiya.",
            },
        ]

    finally:
        dashboard.conversation_memory.clear(conversation_id)

def test_chat_keeps_conversations_isolated(monkeypatch):
    from gateway import dashboard

    conversation_a = "isolation-test-a"
    conversation_b = "isolation-test-b"

    dashboard.conversation_memory.clear(conversation_a)
    dashboard.conversation_memory.clear(conversation_b)

    received_histories = {}

    def fake_answer_question(question, conversation_id=None, history=None):
        received_histories[conversation_id] = history

        return {
            "answer": f"Answer to: {question}",
            "sources": [],
        }

    monkeypatch.setattr(
        dashboard,
        "answer_question",
        fake_answer_question,
    )

    try:
        # Add a message to conversation A.
        client.post(
            "/api/chat",
            json={
                "conversation_id": conversation_a,
                "message": "My secret word is TaintGate.",
            },
        )

        # Start a separate conversation B.
        response = client.post(
            "/api/chat",
            json={
                "conversation_id": conversation_b,
                "message": "Hello!",
            },
        )

        assert response.status_code == 200

        # Conversation B must not receive conversation A's messages.
        assert received_histories[conversation_b] == []

        # Conversation A should retain its own messages.
        assert dashboard.conversation_memory.get_history(
            conversation_a
        ) == [
            {
                "role": "user",
                "content": "My secret word is TaintGate.",
            },
            {
                "role": "assistant",
                "content": "Answer to: My secret word is TaintGate.",
            },
        ]

    finally:
        dashboard.conversation_memory.clear(conversation_a)
        dashboard.conversation_memory.clear(conversation_b)
def test_chat_history_keeps_only_ten_exchanges(monkeypatch):
    from gateway import dashboard

    conversation_id = "history-limit-test"
    dashboard.conversation_memory.clear(conversation_id)

    def fake_answer_question(question, conversation_id=None, history=None):
        return {
            "answer": f"Answer {question}",
            "sources": [],
        }

    monkeypatch.setattr(
        dashboard,
        "answer_question",
        fake_answer_question,
    )

    try:
        for index in range(12):
            response = client.post(
                "/api/chat",
                json={
                    "conversation_id": conversation_id,
                    "message": f"Question {index}",
                },
            )
            assert response.status_code == 200

        history = dashboard.conversation_memory.get_history(
            conversation_id
        )

        assert len(history) == 20
        assert history[0]["content"] == "Question 2"
        assert history[-1]["content"] == "Answer Question 11"

    finally:
        dashboard.conversation_memory.clear(conversation_id)
def test_chat_does_not_save_exchange_when_model_fails(monkeypatch):
    from gateway import dashboard

    conversation_id = "failed-chat-test"
    dashboard.conversation_memory.clear(conversation_id)

    def fake_answer_question(question, conversation_id=None, history=None):
        raise httpx.ConnectError("Ollama unavailable")

    import httpx

    monkeypatch.setattr(
        dashboard,
        "answer_question",
        fake_answer_question,
    )

    try:
        response = client.post(
            "/api/chat",
            json={
                "conversation_id": conversation_id,
                "message": "Hello",
            },
        )

        assert response.status_code == 503
        assert dashboard.conversation_memory.get_history(
            conversation_id
        ) == []

    finally:
        dashboard.conversation_memory.clear(conversation_id)

def test_email_draft_asks_for_missing_subject_and_body(monkeypatch):
    from gateway import dashboard

    conversation_id = "email-missing-fields-test"

    dashboard.email_drafts.pop(conversation_id, None)
    dashboard.conversation_memory.clear(conversation_id)

    monkeypatch.setattr(
        dashboard,
        "plan_email_action",
        lambda message: {
            "intent": "send_email",
            "recipient": "teammate@example.com",
            "subject": None,
            "body": None,
        },
    )

    try:
        first = client.post(
            "/api/chat",
            json={
                "conversation_id": conversation_id,
                "message": "Send an email to teammate@example.com",
            },
        )

        assert first.status_code == 200
        assert first.json()["answer"] == "What should the email subject be?"

        second = client.post(
            "/api/chat",
            json={
                "conversation_id": conversation_id,
                "message": "Project Update",
            },
        )

        assert second.status_code == 200
        assert second.json()["answer"] == "What message would you like to send?"

        assert dashboard.email_drafts[conversation_id] == {
            "recipient": "teammate@example.com",
            "subject": "Project Update",
            "body": None,
        }

    finally:
        dashboard.email_drafts.pop(conversation_id, None)
        dashboard.conversation_memory.clear(conversation_id)


def test_email_draft_creates_preview_without_execution(monkeypatch):
    from gateway import dashboard

    conversation_id = "email-preview-test"

    dashboard.email_drafts.pop(conversation_id, None)
    dashboard.conversation_memory.clear(conversation_id)

    execution_calls = []

    monkeypatch.setattr(
        dashboard,
        "plan_email_action",
        lambda message: {
            "intent": "send_email",
            "recipient": "teammate@example.com",
            "subject": "Project Update",
            "body": "The project is complete.",
        },
    )

    def fake_execute_email_action(**kwargs):
        execution_calls.append(kwargs)
        return "SIMULATED EMAIL ACTION"

    monkeypatch.setattr(
        dashboard,
        "execute_email_action",
        fake_execute_email_action,
    )

    try:
        response = client.post(
            "/api/chat",
            json={
                "conversation_id": conversation_id,
                "message": "Send an email to teammate@example.com",
            },
        )

        assert response.status_code == 200

        result = response.json()

        assert result["answer"].startswith("Here is your email preview.")
        assert result["action_preview"]["recipient"] == "teammate@example.com"
        assert result["action_preview"]["subject"] == "Project Update"
        assert result["action_preview"]["body"] == "The project is complete."

        assert execution_calls == []

        action_id = result["action_preview"]["action_id"]

        pending_action = dashboard.pending_actions[action_id]
        assert pending_action["conversation_id"] == conversation_id
        assert pending_action["recipient"] == "teammate@example.com"
        assert pending_action["subject"] == "Project Update"
        assert pending_action["body"] == "The project is complete."
        assert pending_action["expires_at"] > datetime.now(timezone.utc)
    finally:
        dashboard.pending_actions = {
            key: value
            for key, value in dashboard.pending_actions.items()
            if value["conversation_id"] != conversation_id
        }
        dashboard.email_drafts.pop(conversation_id, None)
        dashboard.conversation_memory.clear(conversation_id)

def test_confirm_action_executes_pending_email_once(monkeypatch):
    from gateway import dashboard

    conversation_id = "email-confirm-test"
    action_id = "test-confirm-action"

    dashboard.pending_actions.pop(action_id, None)

    dashboard.pending_actions[action_id] = {
        "conversation_id": conversation_id,
        "recipient": "teammate@example.com",
        "subject": "Project Update",
        "body": "The project is complete.",
        "expires_at": datetime.now(timezone.utc) + timedelta(minutes=5),
    }

    execution_calls = []

    async def fake_execute_email_action(**kwargs):
        execution_calls.append(kwargs)
        return "SIMULATED EMAIL ACTION"

    monkeypatch.setattr(
        dashboard,
        "execute_email_action",
        fake_execute_email_action,
    )

    try:
        response = client.post(
            "/api/actions/confirm",
            json={
                "conversation_id": conversation_id,
                "action_id": action_id,
            },
        )

        assert response.status_code == 200
        assert response.json()["status"] == "executed"
        assert len(execution_calls) == 1

        assert execution_calls[0]["recipient"] == "teammate@example.com"
        assert execution_calls[0]["subject"] == "Project Update"
        assert execution_calls[0]["body"] == "The project is complete."

        assert action_id not in dashboard.pending_actions

        # A second confirmation must not execute the same action.
        second_response = client.post(
            "/api/actions/confirm",
            json={
                "conversation_id": conversation_id,
                "action_id": action_id,
            },
        )

        assert second_response.status_code == 404
        assert len(execution_calls) == 1

    finally:
        dashboard.pending_actions.pop(action_id, None)


def test_cancel_action_does_not_execute_email(monkeypatch):
    from gateway import dashboard

    conversation_id = "email-cancel-test"
    action_id = "test-cancel-action"

    dashboard.pending_actions.pop(action_id, None)

    dashboard.pending_actions[action_id] = {
        "conversation_id": conversation_id,
        "recipient": "teammate@example.com",
        "subject": "Project Update",
        "body": "The project is complete.",
    }

    execution_calls = []

    async def fake_execute_email_action(**kwargs):
        execution_calls.append(kwargs)
        return "SIMULATED EMAIL ACTION"

    monkeypatch.setattr(
        dashboard,
        "execute_email_action",
        fake_execute_email_action,
    )

    try:
        response = client.post(
            "/api/actions/cancel",
            json={
                "conversation_id": conversation_id,
                "action_id": action_id,
            },
        )

        assert response.status_code == 200
        assert response.json()["status"] == "cancelled"

        assert action_id not in dashboard.pending_actions
        assert execution_calls == []

    finally:
        dashboard.pending_actions.pop(action_id, None)

def test_confirm_action_rejects_wrong_conversation(monkeypatch):
    from gateway import dashboard

    action_id = "email-wrong-conversation-test"

    dashboard.pending_actions.pop(action_id, None)

    dashboard.pending_actions[action_id] = {
        "conversation_id": "conversation-owner",
        "recipient": "teammate@example.com",
        "subject": "Project Update",
        "body": "The project is complete.",
        "expires_at": datetime.now(timezone.utc) + timedelta(minutes=5),
    }

    execution_calls = []

    async def fake_execute_email_action(**kwargs):
        execution_calls.append(kwargs)
        return "SIMULATED EMAIL ACTION"

    monkeypatch.setattr(
        dashboard,
        "execute_email_action",
        fake_execute_email_action,
    )

    try:
        response = client.post(
            "/api/actions/confirm",
            json={
                "conversation_id": "different-conversation",
                "action_id": action_id,
            },
        )

        assert response.status_code == 403
        assert execution_calls == []

        # The rightful owner should still have the pending action.
        assert action_id in dashboard.pending_actions

    finally:
        dashboard.pending_actions.pop(action_id, None)


def test_email_drafts_are_isolated_between_conversations(monkeypatch):
    from gateway import dashboard

    conversation_a = "email-draft-isolation-a"
    conversation_b = "email-draft-isolation-b"

    dashboard.email_drafts.pop(conversation_a, None)
    dashboard.email_drafts.pop(conversation_b, None)

    monkeypatch.setattr(
        dashboard,
        "plan_email_action",
        lambda message: {
            "intent": "send_email",
            "recipient": "teammate@example.com",
            "subject": None,
            "body": None,
        },
    )

    try:
        first = client.post(
            "/api/chat",
            json={
                "conversation_id": conversation_a,
                "message": "Send an email to teammate@example.com",
            },
        )

        assert first.status_code == 200
        assert first.json()["answer"] == "What should the email subject be?"

        # Conversation B must not inherit conversation A's draft.
        second = client.post(
            "/api/chat",
            json={
                "conversation_id": conversation_b,
                "message": "Hello",
            },
        )

        assert second.status_code == 200
        assert second.json()["answer"] != "What should the email subject be?"

        assert conversation_a in dashboard.email_drafts
        assert conversation_b not in dashboard.email_drafts

    finally:
        dashboard.email_drafts.pop(conversation_a, None)
        dashboard.email_drafts.pop(conversation_b, None)
def test_confirm_action_rejects_expired_action(monkeypatch):
    from gateway import dashboard

    conversation_id = "expired-action-test"
    action_id = "expired-email-action"

    dashboard.pending_actions[action_id] = {
        "conversation_id": conversation_id,
        "recipient": "teammate@example.com",
        "subject": "Project Update",
        "body": "The project is complete.",
        "expires_at": datetime.now(timezone.utc) - timedelta(seconds=1),
    }

    execution_calls = []

    async def fake_execute_email_action(**kwargs):
        execution_calls.append(kwargs)
        return "SIMULATED EMAIL ACTION"

    monkeypatch.setattr(
        dashboard,
        "execute_email_action",
        fake_execute_email_action,
    )

    try:
        response = client.post(
            "/api/actions/confirm",
            json={
                "conversation_id": conversation_id,
                "action_id": action_id,
            },
        )

        assert response.status_code == 410
        assert action_id not in dashboard.pending_actions
        assert execution_calls == []

    finally:
        dashboard.pending_actions.pop(action_id, None)