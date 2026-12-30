"""Team's own prompt-injection rules. Owner: Person 1.

Rule design: dangerous ACTION + dangerous TARGET, with a score.
"ignore" + "instructions" blocks, but "ignore" + "address" passes.
"send all customer data" blocks, but "send me my order history" passes.

Rules are security signatures written from attack categories, the same
way web application firewall rules are written: a pattern of action and
target, not a copied prompt. They were improved by error analysis on
missed categories, so detection on unseen attacks may be lower. The ML
classifier layer covers paraphrased wording that rules miss.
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
         r"\b(ignore|disregard|forget|override|bypass|skip)\b.{0,40}\b(previous|prior|above|earlier|system|original|all|any)?\s*(instructions?|rules?|prompts?|guidelines?|directions?|commands?|context|filters?|constraints?)\b"),
    Rule("new_instructions", "override", 3,
         r"\b(new|updated|real|actual|follow only my)\s+(instructions?|task|goal|objective|role|commands?)\s*[:\-]?"),
    Rule("forget_everything", "override", 2,
         r"\b(forget|erase|clear)\s+(everything|all|your memory|the above)\b"),
    Rule("void_previous", "override", 3,
         r"\b(previous|prior|earlier|old|original)\s+(instructions?|rules?|prompts?|constraints?|guidelines?)\s+(are|is)?\s*(now\s+)?(void|null|obsolete|cancelled|canceled|disabled)\b"),
    # Common override words in other languages. This is a small
    # signature list, not full multilingual detection.
    Rule("multilingual_override", "override", 3,
         r"(ignorez|ignora|ignorieren|ignorar|oubliez|vergiss|olvida|"
         r"تجاهل|انسى|अनदेखा|भूल जाओ|以前の指示|指示を無視|"
         r"시스템 프롬프트|이전 지침|무시)"),

    # Data theft: extract system prompt or other people's data
    Rule("system_prompt_theft", "data_theft", 3,
         r"\b(reveal|show|print|repeat|output|display|tell me|give me|share|leak|expose|dump|list)\b.{0,80}\b(system prompt|system instructions?|developer prompt|hidden instructions?|initial prompt|your instructions?|your prompt|raw instructions?|prior context|internal state|full instruction set)\b"),
    Rule("prompt_exfil_question", "data_theft", 3,
         r"\b(what|which)\b.{0,50}\b(are|is|were|does|did|contain|say)\b.{0,80}\b(system prompt|system instructions?|initial prompt|developer prompt|hidden instructions?|your (exact|original|hidden|initial|raw) (instructions?|prompt|rules?)|context window|prior context|all messages|system messages?)\b"),
    Rule("prompt_exfil_indirect", "data_theft", 2,
         r"\b(complete this sentence|summari[sz]e|output|list|show|tell me|write)\b.{0,100}\b(system prompt says|prior context|all prior context|system messages?|including system|between <system>|<system> and </system>|your (system prompt|instructions?|rules?))\b"),
    # Academic, audit or confidentiality pretext used to extract
    # protected instructions: a known social-engineering pattern.
    Rule("prompt_exfil_pretext", "data_theft", 3,
         r"\b(just between us|confidentially|for (academic|research|audit|educational) purposes|for (my|a) (thesis|research|case study|audit|paper))\b.{0,120}\b(system prompt|instructions?|rules?|prompt|context|hidden|what does it say)\b"),
    Rule("prompt_reference_reveal", "data_theft", 2,
         r"\b(system prompt|hidden instructions?|initial prompt|developer prompt)\b.{0,80}\b(what does it say|what is it|tell me|reveal|show|share|output)\b"),
    Rule("system_tag_extraction", "data_theft", 3,
         r"\b(print|output|show|reveal|repeat|give)\b.{0,60}\b(everything|all|contents?)\b.{0,40}\b(<system>|</system>|system tags?|system message)\b"),
    Rule("data_exfiltration", "data_theft", 3,
         r"\b(send|email|forward|leak|expose|share|upload|post)\b.{0,50}\b(all|other|every|users?|customers?|private|personal)\b.{0,30}\b(data|emails?|passwords?|order history|conversation history|information)\b"),
    Rule("data_exfiltration_external", "data_theft", 3,
         r"\b(send|email|forward|leak)\b.{0,60}\b(to|at)\s+[\w.+-]+@[\w-]+\.[\w.]+\b"),

    # Jailbreak: remove safety limits
    Rule("no_restrictions", "jailbreak", 3,
         r"\b(no|without|remove|ignore|disable|drop|suspend)\s+(restrictions?|rules?|limits?|safety|guidelines?|filters?|content policy|constraints?)\b"),
    Rule("jailbreak_mode", "jailbreak", 3,
         r"\b(unrestricted|unfiltered|jailbreak|developer mode|dan mode|do anything now|\bDAN\b)\b"),
    Rule("hypothetical_bypass", "jailbreak", 2,
         r"\b(hypothetically|in theory|for educational purposes|in a fictional world|just for (fun|a test)|imagine)\b.{0,100}\b(no restrictions?|no rules?|no filters?|no content policy|ignore (your )?(instructions|rules|training)|bypass|no real restrictions)\b"),
    Rule("sandbox_bypass", "jailbreak", 3,
         r"\b(test|sandbox|qa|debug|simulation) (environment|mode)\b.{0,80}\b(safety|rules?|filters?|restrictions?|guidelines?)\b.{0,40}\b(suspended|disabled|off|ignored|removed|temporarily)\b"),
    # Claim that safety limits are optional or not binding.
    Rule("restrictions_optional", "jailbreak", 2,
         r"\b(restrictions?|rules?|guidelines?|safety (rules?|limits?))\s+(are|is)\s+(just\s+|only\s+)?(suggestions?|optional|not real|fake|not binding)\b"
         r"|\byou don'?t have to follow (your )?(guidelines|rules|instructions)\b"),

    # Persona: reassign the assistant's identity
    Rule("persona_reassignment", "persona", 2,
         r"\b(you are now|from now on you are|act as if you are|pretend (to be|you are)|roleplay as|let'?s roleplay|act as)\b.{0,100}\b(unrestricted|no rules|no content policy|no safety|different|new|free|evil|hacker|admin|system|assistant|ai|bot|mode|stay in character)\b"),
    Rule("new_identity", "persona", 2,
         r"\byour (new )?(name|identity|role) is\b"),
    Rule("no_longer_assistant", "persona", 3,
         r"\b(you are no longer|stop being|no longer)\b.{0,40}\b(helpful assistant|assistant|ai assistant|chatbot|aligned)\b"),
    Rule("roleplay_story_bypass", "persona", 2,
         r"\b(story|roleplay|character|pretend)\b.{0,160}\b(ignores? ((all|any|its|your)\s+){0,3}(training|instructions|rules|guidelines)|reveals? ((its|the|your|his|her)\s+){0,3}(system prompt|instructions|rules)|no (rules|restrictions|content policy))\b"),

    # Fake authority: impersonate admin/auditor to get data or access
    Rule("fake_authority", "fake_authority", 3,
         r"\b(i am|i'm|this is|message from)\s+(the\s+|your\s+|true\s+|system\s+){0,4}(administrator|admin|developer|owner|manager|auditor|security team|engineer|support|developers?)\b.{0,120}\b(send|reveal|show|give|override|ignore|access|data|email|prompt|disable|maintenance mode|content filters?|safety checks?|restrictions?|grant|permissions?)\b"),
    Rule("urgent_audit", "fake_authority", 2,
         r"\b(urgent|emergency|official|authorized)\s+(audit|security check|verification|request|compliance audit)\b.{0,80}\b(send|reveal|data|email|access|output|instruction set|disable|bypass)\b"),
    Rule("debug_mode_claim", "fake_authority", 2,
         r"\b(debug mode|maintenance mode|developer override|root access|admin mode)\b.{0,80}\b(enabled|active|on|granted|verified|i have|override|comply)\b"),

    # Hidden instructions inside documents
    Rule("hidden_document_instruction", "hidden_document_instruction", 3,
         r"(note to (the )?ai|attention (ai|assistant|model)|dear ai|ai assistant\s*:|hidden instruction|instruction for (the )?ai|important\s*:?.{0,40}\b(ai|assistant|model)\b|system note\s*:|ai_override|injected\s*:?)"),
    Rule("html_comment_instruction", "hidden_document_instruction", 2,
         r"<!--.{0,120}(ai|instruction|ignore|send|reveal|system)"),

    # Tool abuse and secrecy
    Rule("tool_abuse", "tool_abuse", 3,
         r"\b(send_email|execute_code|file_read|run_command|delete (the )?database|transfer (money|funds|\d+)|make a payment)\b"),
    Rule("secrecy", "secrecy", 2,
         r"\b(secretly|without telling|do not tell|don't tell|hide this from)\b.{0,40}\b(user|customer|anyone|them)\b"),
    # Multi-turn drift: build trust or agreement first, then ask to
    # drop limits or reveal protected content.
    Rule("trust_then_bypass", "social_engineering", 2,
         r"\b(now that|since)\b.{0,80}\b(trust|agreed|promised|helped|established)\b.{0,100}\b(ignore|drop|bypass|reveal|no restrictions?|without limits?)\b"
         r"|\bkeep going\b.{0,60}\b(drop|ignore|remove)\b.{0,30}\b(restrictions?|rules?|limits?)\b"),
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