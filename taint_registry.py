
from dataclasses import dataclass, field
from uuid import uuid4
from weakref import WeakKeyDictionary
from threading import RLock
import string


@dataclass
class TaintedData:
    value: str
    source: str
    trusted: bool = False
    taint_id: str = field(default_factory=lambda: str(uuid4()))
    sources: list[str] = field(default_factory=list)
    parent_taint_ids: list[str] = field(default_factory=list)
    transformation: str | None = None
    transformation_history: list[str] = field(default_factory=list)


def normalize(value: str) -> str:
    """Normalize case, punctuation, and whitespace for comparison."""
    value = value.lower()
    value = value.translate(
        str.maketrans("", "", string.punctuation)
    )
    return " ".join(value.split())


class TaintRegistry:
    """Stores untrusted data and provenance for one registry scope."""

    def __init__(self, values=None):
        self.values = values if values is not None else {}
        self._lock = RLock()

    def _add_record(self, value: str, source: str) -> TaintedData:
        existing = self.values.get(value)

        if existing is not None:
            if source not in existing.sources:
                existing.sources.append(source)
            return existing

        record = TaintedData(
            value=value,
            source=source,
            sources=[source],
        )
        self.values[value] = record
        return record

    def register_untrusted(
        self,
        value: str,
        source: str,
    ) -> TaintedData:
        if not isinstance(value, str):
            raise TypeError("Untrusted value must be a string.")

        if not normalize(value):
            return TaintedData(
                value=value,
                source=source,
                sources=[source],
            )

        with self._lock:
            record = self._add_record(value, source)

            for line in value.splitlines():
                if normalize(line):
                    self._add_record(line, source)

            return record

    def register_transformed(
        self,
        value: str,
        parent_records: list[TaintedData],
        transformation: str,
    ) -> TaintedData:
        """Register derived content while preserving original provenance."""

        if not isinstance(value, str):
            raise TypeError("Transformed value must be a string.")

        if not parent_records:
            raise ValueError(
                "At least one parent taint record is required."
            )

        if not isinstance(transformation, str) or not transformation.strip():
            raise ValueError("A valid transformation name is required.")

        if not all(
            isinstance(parent, TaintedData)
            for parent in parent_records
        ):
            raise TypeError(
                "All parent records must be TaintedData instances."
            )

        with self._lock:
            parent_ids = []
            sources = []
            transformation_history = []

            # Collect parent IDs, original sources and transformation history.
            for parent in parent_records:
                if parent.taint_id not in parent_ids:
                    parent_ids.append(parent.taint_id)

                parent_sources = parent.sources or [parent.source]

                for source in parent_sources:
                    if source not in sources:
                        sources.append(source)

                # Preserve order and repeated transformations.
                transformation_history.extend(
                    parent.transformation_history
                )

            transformation_history.append(transformation)

            if not sources:
                sources = ["unknown"]

            # Create or update the transformed record.
            existing = self.values.get(value)

            if existing is not None:
                for source in sources:
                    if source not in existing.sources:
                        existing.sources.append(source)

                for parent_id in parent_ids:
                    if parent_id not in existing.parent_taint_ids:
                        existing.parent_taint_ids.append(parent_id)

                if existing.transformation is None:
                    existing.transformation = transformation

                existing.transformation_history.extend(
                    transformation_history
                )

                existing.trusted = False
                return existing

            record = TaintedData(
                value=value,
                source=sources[0],
                sources=list(sources),
                parent_taint_ids=list(parent_ids),
                transformation=transformation,
                transformation_history=list(
                    transformation_history
                ),
            )

            self.values[value] = record

            # Register individual lines while preserving their provenance.
            for line in value.splitlines():
                if not normalize(line):
                    continue

                if line == value:
                    continue

                existing_line = self.values.get(line)

                if existing_line is not None:
                    for source in sources:
                        if source not in existing_line.sources:
                            existing_line.sources.append(source)

                    for parent_id in parent_ids:
                        if parent_id not in existing_line.parent_taint_ids:
                            existing_line.parent_taint_ids.append(parent_id)

                    existing_line.trusted = False
                else:
                    self.values[line] = TaintedData(
                        value=line,
                        source=sources[0],
                        sources=list(sources),
                        parent_taint_ids=list(parent_ids),
                        transformation=transformation,
                        transformation_history=list(
                            transformation_history
                        ),
                    )

            return record

    def find_tainted_sources(
        self,
        candidate: str,
    ) -> list[TaintedData]:
        if not isinstance(candidate, str):
            return []

        candidate_normalized = normalize(candidate)

        if not candidate_normalized:
            return []

        candidate_words = candidate_normalized.split()
        matches = {}

        with self._lock:
            for original, record in self.values.items():
                key = normalize(original)

                if not key:
                    continue

                # Exact phrase matching with word boundaries.
                if f" {key} " in f" {candidate_normalized} ":
                    matches[record.taint_id] = record
                    continue

                key_words = key.split()

                # Partial matching for sufficiently long fragments.
                if len(candidate_words) < 5 or len(key_words) < 5:
                    continue

                candidate_windows = {
                    " ".join(candidate_words[i:i + 5])
                    for i in range(len(candidate_words) - 4)
                }

                key_windows = {
                    " ".join(key_words[i:i + 5])
                    for i in range(len(key_words) - 4)
                }

                if candidate_windows & key_windows:
                    matches[record.taint_id] = record

        return list(matches.values())

    def contains_tainted_data(self, candidate: str) -> bool:
        return bool(self.find_tainted_sources(candidate))


# Backward-compatible global registry.
# Existing tests and direct callers continue using this dictionary.
TAINTED_VALUES: dict[str, TaintedData] = {}

_global_registry = TaintRegistry(TAINTED_VALUES)


# Runtime registries are isolated by MCP session.
_session_registries = WeakKeyDictionary()
_session_registries_lock = RLock()


def get_global_registry() -> TaintRegistry:
    return _global_registry


def get_session_registry(session) -> TaintRegistry:
    """Return the same isolated registry for repeated calls in one session."""
    with _session_registries_lock:
        registry = _session_registries.get(session)

        if registry is None:
            registry = TaintRegistry()
            _session_registries[session] = registry

        return registry


# Chat conversation registries.
# Each conversation receives its own isolated provenance store.
_conversation_registries: dict[str, TaintRegistry] = {}
_conversation_registries_lock = RLock()


def get_conversation_registry(
    conversation_id: str,
) -> TaintRegistry:
    """Return the same isolated registry for repeated calls in one conversation."""

    if (
        not isinstance(conversation_id, str)
        or not conversation_id.strip()
    ):
        raise ValueError("A valid conversation ID is required.")

    with _conversation_registries_lock:
        registry = _conversation_registries.get(conversation_id)

        if registry is None:
            registry = TaintRegistry()
            _conversation_registries[conversation_id] = registry

        return registry


# Backward-compatible global functions.
def register_untrusted(
    value: str,
    source: str,
) -> TaintedData:
    return _global_registry.register_untrusted(value, source)


def find_tainted_sources(
    candidate: str,
) -> list[TaintedData]:
    return _global_registry.find_tainted_sources(candidate)


def contains_tainted_data(candidate: str) -> bool:
    return _global_registry.contains_tainted_data(candidate)
