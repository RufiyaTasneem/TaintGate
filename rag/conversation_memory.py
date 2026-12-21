from collections import OrderedDict
from threading import RLock


MAX_CONVERSATIONS = 100
MAX_EXCHANGES = 10
MAX_MESSAGES = MAX_EXCHANGES * 2


class ConversationMemory:
    """Thread-safe, bounded in-memory conversation history."""

    def __init__(self):
        self._conversations = OrderedDict()
        self._lock = RLock()

    def get_history(self, conversation_id: str) -> list[dict]:
        """Return a copy of the conversation history."""
        with self._lock:
            messages = self._conversations.get(conversation_id, [])
            self._conversations.move_to_end(
                conversation_id,
            ) if conversation_id in self._conversations else None

            return [message.copy() for message in messages]

    def add_message(
        self,
        conversation_id: str,
        role: str,
        content: str,
    ) -> None:
        """Add a user or assistant message to a conversation."""
        if not conversation_id or not conversation_id.strip():
            raise ValueError("Conversation ID cannot be blank.")

        if role not in {"user", "assistant"}:
            raise ValueError("Role must be user or assistant.")

        if not isinstance(content, str) or not content.strip():
            raise ValueError("Message content cannot be blank.")

        with self._lock:
            if conversation_id not in self._conversations:
                self._conversations[conversation_id] = []

            messages = self._conversations[conversation_id]
            messages.append({
                "role": role,
                "content": content.strip(),
            })

            # Keep only the most recent 10 exchanges.
            del messages[:-MAX_MESSAGES]

            self._conversations.move_to_end(conversation_id)

            # Evict the least recently used conversation if necessary.
            while len(self._conversations) > MAX_CONVERSATIONS:
                self._conversations.popitem(last=False)

    def clear(self, conversation_id: str) -> None:
        """Remove one conversation's history."""
        with self._lock:
            self._conversations.pop(conversation_id, None)


conversation_memory = ConversationMemory()
