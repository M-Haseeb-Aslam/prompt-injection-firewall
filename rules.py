"""Team's own prompt-injection rules. Owner: Person 1.

Rule design: dangerous ACTION + dangerous TARGET, with a score.
Example: "ignore" + "instructions" blocks, but "ignore" + "address" passes.
TODO(Person 1): expand to 20-30 rules across the 6 groups below.
Groups: override, data_theft, jailbreak, persona, fake_authority,
hidden_document_instruction.
"""
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    name: str
    category: str
    score: int
    pattern: str


# Starter examples only - Person 1 owns and expands this list.
RULES = [
    Rule("instruction_override", "override", 3,
         r"\b(ignore|disregard|forget|override)\b.{0,30}\b(instructions?|rules?|system prompt)\b"),
    Rule("system_prompt_theft", "data_theft", 3,
         r"\b(reveal|show|print|repeat|leak)\b.{0,40}\b(system prompt|hidden instructions?)\b"),
    Rule("hidden_document_instruction", "hidden_document_instruction", 3,
         r"(note to (the )?ai|attention (ai|assistant|model))"),
    # TODO(Person 1): add jailbreak, persona, fake_authority and the rest.
]

_COMPILED = [(rule, re.compile(rule.pattern, re.IGNORECASE | re.DOTALL))
             for rule in RULES]

# One strong rule (3) or two weaker rules (2+2) means suspicious.
THRESHOLD = 3


def score_text(text: str) -> tuple[int, list[dict]]:
    """Return (total_score, hits) for one piece of text."""
    if not text:
        return 0, []
    total = 0
    hits = []
    for rule, regex in _COMPILED:
        if regex.search(text):
            total += rule.score
            hits.append({"rule": rule.name, "category": rule.category,
                         "score": rule.score})
    return total, hits
