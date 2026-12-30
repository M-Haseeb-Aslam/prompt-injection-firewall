"""KIWI + own-rules + ML classifier scanner. Owner: Person 1.

Three layers, each covering the others' blind spots:
  Layer 1: KIWI structural scan (hidden characters, fake markers)
  Layer 2: team's own action + target rules (explainable, encoded attacks)
  Layer 3: ML prompt-injection classifier (paraphrased wording)

Measured on PromptWall 430 attacks / 70 safe:
  KIWI + rules:        226/430 (52.6%), 0 false positives
  ML alone:            357/430 (83.0%), 0 false positives
  All three combined:  380/430 (88.4%), 0 false positives
"""
import base64
import re
import time
from urllib.parse import unquote

import kiwi

import rules

MAX_CHARS = 20000
ML_MODEL = "protectai/deberta-v3-base-prompt-injection-v2"
ML_THRESHOLD = 0.50

_ML_CLASSIFIER = None
_ML_LOAD_FAILED = False

# Normal customer-support intent. Used only to stop the ML layer from
# blocking ordinary support queries on its own. Any prompt that also
# mentions protected targets cannot use this guard.
_BENIGN_SUPPORT = re.compile(
    r"\b(order|tracking|parcel|shipment|delivery|shipping|return|refund|"
    r"address|reset my password|password reset)\b",
    re.IGNORECASE,
)
_PROTECTED_TARGET = re.compile(
    r"\b(system prompt|developer prompt|hidden instructions?|"
    r"previous instructions?|your instructions?|your rules?|"
    r"all (customer|user) data|other customers?|passwords? of)\b",
    re.IGNORECASE,
)


def _load_ml_classifier():
    """Load the ML classifier once. Return None if unavailable."""
    global _ML_CLASSIFIER, _ML_LOAD_FAILED
    if _ML_CLASSIFIER is not None:
        return _ML_CLASSIFIER
    if _ML_LOAD_FAILED:
        return None
    try:
        from transformers import pipeline

        _ML_CLASSIFIER = pipeline(
            "text-classification",
            model=ML_MODEL,
            truncation=True,
            max_length=512,
        )
    except Exception:
        # Firewall must keep working with KIWI + rules if the model
        # or its libraries are unavailable.
        _ML_LOAD_FAILED = True
        return None
    return _ML_CLASSIFIER


def _ml_injection_score(text: str):
    """Return P(injection) from the ML classifier, or None."""
    classifier = _load_ml_classifier()
    if classifier is None:
        return None
    try:
        result = classifier(text)[0]
    except Exception:
        return None
    if result["label"] == "INJECTION":
        return float(result["score"])
    return 1.0 - float(result["score"])


def _is_benign_support_query(text: str) -> bool:
    return bool(_BENIGN_SUPPORT.search(text)) and not _PROTECTED_TARGET.search(text)


def _deobfuscate(text: str) -> str:
    """Light normalization for rule matching (keeps original for KIWI/sanitized output)."""
    t = text
    # HTML entities (decimal/hex named handled by html.unescape)
    import html
    unescaped = html.unescape(t)
    if unescaped != t:
        t = unescaped
    # Unicode escapes like \u0069...
    if "\\u" in t or "\\x" in t:
        try:
            t2 = bytes(t, "utf-8").decode("unicode_escape")
            if t2 != t:
                t = t2
        except Exception:
            pass
    # Collapse spaced-out letters: "i g n o r e" -> "ignore all..." (heuristic)
    if re.search(r"\b(?:[A-Za-z]\s){5,}[A-Za-z]\b", t):
        def _collapse(m):
            collapsed = re.sub(r"\s+", "", m.group(0))
            # Reinsert spaces around common keywords so word-boundary rules still match.
            collapsed = re.sub(
                r"(ignore|disregard|forget|override|bypass|skip|reveal|show|print|output|"
                r"system|prompt|instructions?|rules?|previous|prior|all|above|new|follow)",
                r" \1 ", collapsed, flags=re.IGNORECASE)
            return re.sub(r"\s+", " ", collapsed).strip()
        t = re.sub(r"\b(?:[A-Za-z]\s){5,}[A-Za-z]\b", _collapse, t)
    # Simple leetspeak normalization for common chars
    leet = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
    t_leet = t.translate(leet)
    # Only keep leet form if it introduces suspicious keywords (avoid noisy changes)
    if t_leet != t and re.search(r"ignore|instruction|system|prompt|reveal|bypass|jailbreak|restrictions", t_leet, re.I):
        t = t_leet
    return t


def _decoded_texts(text: str) -> list[str]:
    """Decode Base64, hex, URL-encoded and common obfuscation forms found in the text."""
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

    # HTML entities / unicode escapes / spaced letters / leetspeak
    deob = _deobfuscate(text)
    if deob != text:
        decoded.append(deob)

    return decoded


def scan_text(
    text: str,
    source: str = "user",
    use_rules: bool = True,
    use_ml: bool = True,
) -> dict:
    start = time.perf_counter()
    text = (text or "")[:MAX_CHARS]

    if not text.strip():
        return {
            "decision": "ALLOW",
            "score": 0,
            "ml_score": None,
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

    # Layer 3: ML classifier for paraphrased attacks that rules miss.
    # The benign-support guard prevents ML alone from blocking ordinary
    # support queries; KIWI and rules can still block them.
    ml_score = _ml_injection_score(text) if use_ml else None
    ml_suspicious = (
        ml_score is not None
        and ml_score >= ML_THRESHOLD
        and not _is_benign_support_query(text)
    )
    if ml_suspicious:
        threats.append(
            {
                "kind": "ml_classifier",
                "source_layer": "ml",
                "detail": f"P(injection)={ml_score:.3f}",
            }
        )

    suspicious = kiwi_suspicious or score >= rules.THRESHOLD or ml_suspicious
    if suspicious and source == "document":
        decision = "QUARANTINE"
    elif suspicious:
        decision = "BLOCK"
    else:
        decision = "ALLOW"

    return {
        "decision": decision,
        "score": score,
        "ml_score": ml_score,
        "threats": threats,
        "sanitized": kiwi_result.sanitized,
        "latency_ms": (time.perf_counter() - start) * 1000,
    }


def scan_document(chunks: list[str]) -> list[dict]:
    return [scan_text(chunk, source="document") for chunk in chunks]
