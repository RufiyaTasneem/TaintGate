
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
    history: list[dict] | None = None,
) -> dict:
    """Retrieve passages, track provenance, and generate an answer."""

    history = history or []

    # Retrieve relevant document passages.
    if conversation_id is None:
        passages = retrieve(question, top_k=3)
    else:
        passages = retrieve(
            question,
            top_k=3,
            conversation_id=conversation_id,
        )

    # Return a fallback only when neither documents nor history exist.
    if not passages and not history:
        return {
            "answer": (
                "I couldn't find relevant information "
                "in the local knowledge base."
            ),
            "sources": [],
        }

    # Select the appropriate provenance registry.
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

    # Register conversation history as untrusted.
    for message in history:
        if not isinstance(message, dict):
            continue

        role = message.get("role")
        content = message.get("content")

        if (
            role in {"user", "assistant"}
            and isinstance(content, str)
            and content.strip()
        ):
            register(
                content,
                f"conversation_history:{role}",
            )

    # Build context from retrieved document passages.
    context = "\n\n".join(
        f"Source: {item['source']}\n{item['text']}"
        for item in passages
    )

    # Generate an answer using document context and conversation history.
    answer = generate_answer(
        question,
        context,
        history=history,
    )

    # Collect source filenames from the current retrieval.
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
