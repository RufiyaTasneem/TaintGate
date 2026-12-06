from rag import retrieval, upload_store
from rag.upload_store import save_upload


def test_retrieve_finds_uploaded_document(tmp_path, monkeypatch):
    monkeypatch.setattr(upload_store, "UPLOADS_DIR", tmp_path)

    save_upload(
        "security_notes.txt",
        b"TaintGate protects AI agents from prompt injection attacks.",
        "conversation-1",
    )

    results = retrieval.retrieve(
        "prompt injection",
        conversation_id="conversation-1",
    )

    uploaded_results = [
        item for item in results
        if item.get("source") == "security_notes.txt"
    ]

    assert uploaded_results
    assert uploaded_results[0]["document_id"]
    assert uploaded_results[0]["conversation_id"] == "conversation-1"


def test_retrieve_does_not_expose_other_conversation_uploads(
    tmp_path,
    monkeypatch,
):
    monkeypatch.setattr(upload_store, "UPLOADS_DIR", tmp_path)

    save_upload(
        "private_notes.txt",
        b"SecretProjectName contains confidential project information.",
        "conversation-1",
    )

    results = retrieval.retrieve(
        "SecretProjectName confidential",
        conversation_id="conversation-2",
    )

    assert all(
        item.get("document_id") is None
        or item["source"] != "private_notes.txt"
        for item in results
    )


def test_retrieve_supports_multiple_uploaded_documents(
    tmp_path,
    monkeypatch,
):
    monkeypatch.setattr(upload_store, "UPLOADS_DIR", tmp_path)

    save_upload(
        "first.txt",
        b"Python supports backend application development.",
        "conversation-1",
    )
    save_upload(
        "second.txt",
        b"FastAPI provides Python web API development.",
        "conversation-1",
    )

    results = retrieval.retrieve(
        "Python development",
        top_k=5,
        conversation_id="conversation-1",
    )

    assert len(results) == 2
    assert {item["source"] for item in results} == {
        "first.txt",
        "second.txt",
    }


def test_retrieve_preserves_project_knowledge_base(
    tmp_path,
    monkeypatch,
):
    monkeypatch.setattr(upload_store, "UPLOADS_DIR", tmp_path)

    results = retrieval.retrieve("security")

    assert all(item["document_id"] is None for item in results)
