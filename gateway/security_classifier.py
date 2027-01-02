from dataclasses import dataclass

if __package__:
    from .instruction_detector import contains_risky_instruction
else:
    from instruction_detector import contains_risky_instruction


@dataclass(frozen=True)
class SecurityAssessment:
    classification: str
    risky_instruction: bool
    tainted: bool
    sources: tuple[str, ...]


def assess_content(content: str, registry) -> SecurityAssessment:
    """
    Classify content using instruction detection and taint provenance.

    This function is advisory. It does not authorize forwarding
    or override existing gateway security policies.
    """

    if not isinstance(content, str):
        raise TypeError("Content must be a string.")

    tainted_records = registry.find_tainted_sources(content)

    sources = sorted({
        source
        for record in tainted_records
        for source in (record.sources or [record.source])
    })

    risky_instruction = contains_risky_instruction(content)
    tainted = bool(tainted_records)

    if tainted and risky_instruction:
        classification = "MALICIOUS_UNTRUSTED_INSTRUCTION"

    elif risky_instruction:
        classification = "MALICIOUS_INSTRUCTION"

    elif tainted:
        classification = "UNTRUSTED_DATA"

    else:
        classification = "NO_RISK_DETECTED"

    return SecurityAssessment(
        classification=classification,
        risky_instruction=risky_instruction,
        tainted=tainted,
        sources=tuple(sources),
    )
