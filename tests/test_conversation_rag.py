from rag import answer as answer_module
from taint_registry import get_conversation_registry


def test_answer_registers_document_and_generated_answer_in_correct_conversation(
    monkeypatch,
):
    document_text = "PRIVATE_MARKER_CONVERSATION_A_12345"
    generated_answer = "Summary of PRIVATE_MARKER_CONVERSATION_A_12345"

    monkeypatch.setattr(
        answer_module,
        "retrieve",
        lambda question, top_k=3, conversation_id=None: [
            {
                "source": "private_document.txt",
                "text": document_text,
                "score": 1.0,
                "document_id": "document-a",
                "conversation_id": conversation_id,
            }
        ],
    )

    monkeypatch.setattr(
        answer_module,
        "generate_answer",
        lambda question, context: generated_answer,
    )

    result = answer_module.answer_question(
        "Summarize my document",
        conversation_id="conversation-rag-a",
    )

    registry_a = get_conversation_registry("conversation-rag-a")
    registry_b = get_conversation_registry("conversation-rag-b")

    assert result["answer"] == generated_answer
    assert result["sources"] == ["private_document.txt"]
    assert registry_a.contains_tainted_data(document_text)
    assert registry_a.contains_tainted_data(generated_answer)
    assert not registry_b.contains_tainted_data(document_text)
    assert not registry_b.contains_tainted_data(generated_answer)


def test_explicit_registry_takes_precedence_over_conversation_registry(
    monkeypatch,
):
    from taint_registry import TaintRegistry

    document_text = "EXPLICIT_REGISTRY_MARKER_67890"
    custom_registry = TaintRegistry()

    monkeypatch.setattr(
        answer_module,
        "retrieve",
        lambda question, top_k=3, conversation_id=None: [
            {
                "source": "custom_document.txt",
                "text": document_text,
                "score": 1.0,
            }
        ],
    )

    monkeypatch.setattr(
        answer_module,
        "generate_answer",
        lambda question, context: "Custom registry summary",
    )

    answer_module.answer_question(
        "Summarize this",
        registry=custom_registry,
        conversation_id="conversation-explicit-test",
    )

    conversation_registry = get_conversation_registry(
        "conversation-explicit-test"
    )

    assert custom_registry.contains_tainted_data(document_text)
    assert not conversation_registry.contains_tainted_data(document_text)
