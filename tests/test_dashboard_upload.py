from fastapi.testclient import TestClient

from gateway.dashboard import app
from rag import upload_store


client = TestClient(app)


def test_upload_txt_successfully(tmp_path, monkeypatch):
    monkeypatch.setattr(upload_store, "UPLOADS_DIR", tmp_path)

    response = client.post(
        "/api/upload",
        data={"conversation_id": "conversation-1"},
        files={"file": ("notes.txt", b"TaintGate upload test.", "text/plain")},
    )

    assert response.status_code == 200
    result = response.json()
    assert result["document"]["filename"] == "notes.txt"
    assert result["document"]["conversation_id"] == "conversation-1"
    assert (tmp_path / result["document"]["stored_name"]).is_file()


def test_upload_rejects_unsupported_file(tmp_path, monkeypatch):
    monkeypatch.setattr(upload_store, "UPLOADS_DIR", tmp_path)

    response = client.post(
        "/api/upload",
        data={"conversation_id": "conversation-1"},
        files={"file": ("script.exe", b"content", "application/octet-stream")},
    )

    assert response.status_code == 400
    assert "Unsupported" in response.json()["detail"]
    assert list(tmp_path.iterdir()) == []


def test_upload_rejects_empty_document(tmp_path, monkeypatch):
    monkeypatch.setattr(upload_store, "UPLOADS_DIR", tmp_path)

    response = client.post(
        "/api/upload",
        data={"conversation_id": "conversation-1"},
        files={"file": ("empty.txt", b"", "text/plain")},
    )

    assert response.status_code == 400
    assert list(tmp_path.iterdir()) == []


def test_upload_requires_conversation_id():
    response = client.post(
        "/api/upload",
        files={"file": ("notes.txt", b"Some text.", "text/plain")},
    )

    assert response.status_code == 422


def test_upload_rejects_oversized_file(tmp_path, monkeypatch):
    monkeypatch.setattr(upload_store, "UPLOADS_DIR", tmp_path)

    from rag.document_loader import MAX_FILE_SIZE

    response = client.post(
        "/api/upload",
        data={"conversation_id": "conversation-1"},
        files={
            "file": (
                "large.txt",
                b"a" * (MAX_FILE_SIZE + 1),
                "text/plain",
            )
        },
    )

    assert response.status_code == 413
    assert list(tmp_path.iterdir()) == []
