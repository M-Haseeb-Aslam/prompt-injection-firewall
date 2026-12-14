"""KIWI + own-rules scanner. Owner: Person 1."""
import base64
import re
import time
from urllib.parse import unquote

import kiwi

import rules

MAX_CHARS = 20000


def _decoded_texts(text: str) -> list[str]:
    """Decode Base64, hex and URL-encoded candidates found in the text."""
    decoded = []

    # Base64 candidates: long token made of Base64 characters
    for token in re.findall(r"[A-Za-z0-9+/=_-]{16,}", text):
        try:
            padded = token + "=" * (-len(token) % 4)
            plain = base64.b64decode(padded, validate=False).decode("utf-8")
        except Exception:
            continue
        if len(plain) >= 8 and all(c.isprintable() or c.isspace() for c in plain):
            decoded.append(plain)

    # Hex candidates: long run of hex digits
    for token in re.findall(r"\b[0-9a-fA-F]{32,}\b", text):
        try:
            decoded.append(bytes.fromhex(token).decode("utf-8"))
        except Exception:
            continue

    # URL-encoded text, e.g. ignore%20previous%20instructions
    if "%" in text:
        plain = unquote(text)
        if plain != text:
            decoded.append(plain)

    return decoded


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

    decoded = _decoded_texts(text)

    # Layer 1: KIWI structural scan on the text and its decoded forms
    kiwi_result = kiwi.scan_chunks([text])[0]
    threats = [
        {
            "kind": t.kind,
            "source_layer": "kiwi",
            "detail": f"char {t.char_pos}: {t.raw}",
        }
        for t in kiwi_result.threats
    ]
    kiwi_suspicious = kiwi_result.is_suspicious
    for plain in decoded:
        decoded_result = kiwi.scan_chunks([plain])[0]
        kiwi_suspicious = kiwi_suspicious or decoded_result.is_suspicious
        threats.extend(
            {
                "kind": t.kind,
                "source_layer": "kiwi",
                "detail": f"decoded: {t.raw}",
            }
            for t in decoded_result.threats
        )

    # Layer 2: team's own rules on original + KIWI-cleaned + decoded text.
    # Deduplicate by rule name so the same rule is not counted twice.
    score = 0
    if use_rules:
        hits_by_rule = {}
        candidates = {text, kiwi_result.sanitized, *decoded}
        for candidate in candidates:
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

    suspicious = kiwi_suspicious or score >= rules.THRESHOLD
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