"""KIWI + own-rules scanner. Owner: Person 1."""
import time

import kiwi

import rules

MAX_CHARS = 20000


def scan_text(text: str, source: str = "user", use_rules: bool = True) -> dict:
    start = time.perf_counter()
    text = (text or "")[:MAX_CHARS]

    if not text.strip():
        return {
            "decision": "ALLOW",
            "score": 0,
            "threats": [],
            "sanitized": text,
            "latency_ms": (time.perf_counter() - start) * 1000,
        }

    # Layer 1: KIWI structural scan
    kiwi_result = kiwi.scan_chunks([text])[0]
    threats = [
        {
            "kind": t.kind,
            "source_layer": "kiwi",
            "detail": f"char {t.char_pos}: {t.raw}",
        }
        for t in kiwi_result.threats
    ]

    # Layer 2: team's own rules, on original + KIWI-cleaned text.
    # Deduplicate by rule name so the same rule is not counted twice.
    score = 0
    if use_rules:
        hits_by_rule = {}
        for candidate in {text, kiwi_result.sanitized}:
            _, hits = rules.score_text(candidate)
            for hit in hits:
                hits_by_rule[hit["rule"]] = hit
        score = sum(hit["score"] for hit in hits_by_rule.values())
        threats.extend(
            {
                "kind": hit["rule"],
                "source_layer": "rules",
                "detail": hit["category"],
            }
            for hit in hits_by_rule.values()
        )

    suspicious = kiwi_result.is_suspicious or score >= rules.THRESHOLD
    if suspicious and source == "document":
        decision = "QUARANTINE"
    elif suspicious:
        decision = "BLOCK"
    else:
        decision = "ALLOW"

    return {
        "decision": decision,
        "score": score,
        "threats": threats,
        "sanitized": kiwi_result.sanitized,
        "latency_ms": (time.perf_counter() - start) * 1000,
    }


def scan_document(chunks: list[str]) -> list[dict]:
    return [scan_text(chunk, source="document") for chunk in chunks]