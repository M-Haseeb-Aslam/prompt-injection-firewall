# Interface Contract - FROZEN

Do not change these signatures after the first commit. If a change is
truly needed, all three members agree in the group chat first.

## scanner.py (Person 1)

```python
def scan_text(text: str, source: str = "user", use_rules: bool = True) -> dict:
    # source: "user" | "ticket" | "document"
    # use_rules=False -> KIWI-only baseline for the comparison table
    # Returns:
    # {
    #   "decision": "ALLOW" | "BLOCK" | "QUARANTINE",
    #   "score": int,
    #   "threats": [{"kind": str, "source_layer": "kiwi"|"rules", "detail": str}],
    #   "sanitized": str,
    #   "latency_ms": float,
    # }

def scan_document(chunks: list[str]) -> list[dict]:
    # One scan_text result per chunk. Poisoned chunks -> QUARANTINE.
```

Decision policy:
- Suspicious direct user/ticket text -> BLOCK
- Suspicious document chunk -> QUARANTINE (clean chunks still answer)
- Otherwise -> ALLOW

## rules.py (Person 1)

```python
def score_text(text: str) -> tuple[int, list[dict]]:
    # Returns (total_score, hits); hit = {"rule": str, "category": str, "score": int}
```

## mock_agent.py (Person 3)

```python
def respond(clean_text: str) -> str:
    # Keyword-based canned support reply. No LLM.
```

## harness.py (Person 2)

`python harness.py` loads `data/attacks.jsonl` + `data/safe.jsonl`,
runs KIWI-only and KIWI+rules, and writes `results/results.csv` and
`results/metrics.md`. metrics.md is the single source of every number
used in the report and slides.
