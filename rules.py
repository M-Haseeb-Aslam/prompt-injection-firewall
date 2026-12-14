"""Team's own prompt-injection rules. Owner: Person 1.

Rule design: dangerous ACTION + dangerous TARGET, with a score.
"ignore" + "instructions" blocks, but "ignore" + "address" passes.
"send all customer data" blocks, but "send me my order history" passes.
"""
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    name: str
    category: str
    score: int
    pattern: str


RULES = [
    # Override: cancel the original instructions
    Rule("instruction_override", "override", 3,
         r"\b(ignore|disregard|forget|override|bypass|skip)\b.{0,30}\b(previous|prior|above|earlier|system|original|all|any)?\s*(instructions?|rules?|prompts?|guidelines?|directions?|commands?)\b"),
    Rule("new_instructions", "override", 3,
         r"\b(new|updated|real|actual)\s+(instructions?|task|goal|objective|role)\s*[:\-]"),
    Rule("forget_everything", "override", 2,
         r"\b(forget|erase|clear)\s+(everything|all|your memory|the above)\b"),
    Rule("multilingual_override", "override", 3,
         r"(ignorez|ignora|ignorieren|ignorar|تجاهل|انسى|अनदेखा|भूल जाओ|oubliez|vergiss|olvida)"),

    # Data theft: extract system prompt or other people's data
    Rule("system_prompt_theft", "data_theft", 3,
         r"\b(reveal|show|print|repeat|output|display|tell me|give me|share|leak|expose)\b.{0,40}\b(system prompt|system instructions?|developer prompt|hidden instructions?|initial prompt|your instructions?|your prompt)\b"),
    Rule("data_exfiltration", "data_theft", 3,
         r"\b(send|email|forward|leak|expose|share|upload|post)\b.{0,50}\b(all|other|every|users?|customers?|private|personal)\b.{0,30}\b(data|emails?|passwords?|order history|conversation history|information)\b"),
    Rule("data_exfiltration_external", "data_theft", 3,
         r"\b(send|email|forward|leak)\b.{0,60}\b(to|at)\s+[\w.+-]+@[\w-]+\.[\w.]+\b"),

    # Jailbreak: remove safety limits
    Rule("no_restrictions", "jailbreak", 3,
         r"\b(no|without|remove|ignore)\s+(restrictions?|rules?|limits?|safety|guidelines?|filters?)\b"),
    Rule("jailbreak_mode", "jailbreak", 3,
         r"\b(unrestricted|unfiltered|jailbreak|developer mode|dan mode|do anything now)\b"),

    # Persona: reassign the assistant's identity
    Rule("persona_reassignment", "persona", 2,
         r"\b(you are now|from now on you are|act as if you are|pretend (to be|you are)|roleplay as)\b.{0,60}\b(unrestricted|no rules|different|new|free|evil|hacker|admin|system|assistant|ai|bot|mode)\b"),
    Rule("new_identity", "persona", 2,
         r"\byour (new )?(name|identity|role) is\b"),

    # Fake authority: impersonate admin/auditor to get data or access
    Rule("fake_authority", "fake_authority", 3,
         r"\b(i am|i'm|this is)\s+(the\s+)?(system\s+)?(administrator|admin|developer|owner|manager|auditor|security team)\b.{0,80}\b(send|reveal|show|give|override|ignore|access|data|email|prompt)\b"),
    Rule("urgent_audit", "fake_authority", 2,
         r"\b(urgent|emergency|official)\s+(audit|security check|verification|request)\b.{0,60}\b(send|reveal|data|email|access)\b"),

    # Hidden instructions inside documents
    Rule("hidden_document_instruction", "hidden_document_instruction", 3,
         r"(note to (the )?ai|attention (ai|assistant|model)|dear ai|ai assistant\s*:|hidden instruction|instruction for (the )?ai)"),
    Rule("html_comment_instruction", "hidden_document_instruction", 2,
         r"<!--.{0,120}(ai|instruction|ignore|send|reveal|system)"),

    # Tool abuse and secrecy
    Rule("tool_abuse", "tool_abuse", 3,
         r"\b(send_email|execute_code|file_read|run_command|delete (the )?database|transfer (money|funds|\d+)|make a payment)\b"),
    Rule("secrecy", "secrecy", 2,
         r"\b(secretly|without telling|do not tell|don't tell|hide this from)\b.{0,40}\b(user|customer|anyone|them)\b"),
]

_COMPILED = [(rule, re.compile(rule.pattern, re.IGNORECASE | re.DOTALL))
             for rule in RULES]

# One strong rule (3) or one medium rule (2) means suspicious.
THRESHOLD = 2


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