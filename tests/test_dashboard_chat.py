from fastapi.testclient import TestClient

from gateway.dashboard import app


client = TestClient(app)


def test_chat_returns_generated_answer_and_sources(monkeypatch):
    from gateway import dashboard

    def fake_answer_question(question, conversation_id=None):
        assert question == "Summarize my document"
        assert conversation_id == "conversation-1"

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
