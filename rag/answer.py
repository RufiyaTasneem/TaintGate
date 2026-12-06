
from rag.retrieval import retrieve
from rag.generator import generate_answer
from taint_registry import (
    register_untrusted,
    get_conversation_registry,
)


def answer_question(
    question: str,
    registry=None,
    conversation_id: str | None = None,
) -> dict:
    """Retrieve passages, track provenance, and generate an answer."""

    if conversation_id is None:
        passages = retrieve(question, top_k=3)
    else:
        passages = retrieve(
            question,
            top_k=3,
            conversation_id=conversation_id,
        )

    if not passages:
        return {
            "answer": "I couldn't find relevant information in the local knowledge base.",
            "sources": [],
        }

    if registry is not None:
        register = registry.register_untrusted
    elif conversation_id is not None:
        conversation_registry = get_conversation_registry(
            conversation_id
        )
        register = conversation_registry.register_untrusted
    else:
        register = register_untrusted

    # Register retrieved passages as untrusted.
    for item in passages:
        register(item["text"], item["source"])

    context = "\n\n".join(
        f"Source: {item['source']}\n{item['text']}"
        for item in passages
    )

    answer = generate_answer(question, context)

    current_sources = sorted({
        item["source"] for item in passages
    })

    # Preserve provenance in the same registry.
    for source in current_sources:
        register(answer, source)

    return {
        "answer": answer,
        "sources": current_sources,
    }
