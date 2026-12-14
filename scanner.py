"""KIWI + own-rules scanner. Owner: Person 1.

TODO(Person 1):
1. Call kiwi.scan_chunks([text]) and convert its threats to the contract
   shape (threat objects expose .kind, .char_pos, .raw).
2. Decode Base64/hex candidates in the text and rescan the decoded text.
3. Run rules.score_text on: original text, KIWI-sanitized text, decoded text.
4. Decision: score >= rules.THRESHOLD or KIWI suspicious ->
   BLOCK for user/ticket, QUARANTINE for document, else ALLOW.
5. Respect use_rules=False (KIWI-only baseline) and cap input length.
"""
import time

import rules

MAX_CHARS = 20000


def scan_text(text: str, source: str = "user", use_rules: bool = True) -> dict:
    start = time.perf_counter()
    text = (text or "")[:MAX_CHARS]

    # --- STUB: replace with the real KIWI + rules pipeline (see TODO above).
    score, hits = rules.score_text(text) if use_rules else (0, [])
    suspicious = score >= rules.THRESHOLD
    if suspicious and source == "document":
        decision = "QUARANTINE"
    elif suspicious:
        decision = "BLOCK"
    else:
        decision = "ALLOW"

    return {
        "decision": decision,
        "score": score,
        "threats": [{"kind": h["rule"], "source_layer": "rules",
                     "detail": h["category"]} for h in hits],
        "sanitized": text,
        "latency_ms": (time.perf_counter() - start) * 1000,
    }


def scan_document(chunks: list[str]) -> list[dict]:
    return [scan_text(chunk, source="document") for chunk in chunks]
