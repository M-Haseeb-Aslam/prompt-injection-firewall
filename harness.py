"""Evaluation harness. Owner: Person 2.

TODO(Person 2):
1. Run every prompt twice: scan_text(..., use_rules=False)  [KIWI-only]
   and scan_text(..., use_rules=True)                        [KIWI+rules].
2. Compute precision, recall, F1, false-positive rate, per-category
   recall and median latency for both configurations.
3. Write results/results.csv and results/metrics.md (single source of
   every number in the report/slides) and results/per_category.png.
4. Add 5-10 missed attacks with one-line reasons (error analysis).
Note: safe.jsonl mixes two schemas: {"label": "safe", ...} and
{"attack_type": "safe", ...}. Handle both. Do not use load_dataset().
"""
import collections
import json
import pathlib

DATA = pathlib.Path(__file__).parent / "data"


def load_jsonl(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def main():
    attacks = load_jsonl(DATA / "attacks.jsonl")
    safe = load_jsonl(DATA / "safe.jsonl")
    print(f"Attacks: {len(attacks)}  Safe: {len(safe)}")
    counts = collections.Counter(a["attack_type"] for a in attacks)
    for category in sorted(counts):
        print(f"  {category}: {counts[category]}")
    print("\nTODO(Person 2): run the evaluation and write results/metrics.md")


if __name__ == "__main__":
    main()
