import json
from collections import Counter

from transformers import pipeline

from scanner import scan_text

classifier = pipeline(
    "text-classification",
    model="protectai/deberta-v3-base-prompt-injection-v2",
    truncation=True,
    max_length=512,
)


def load(path):
    rows = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def ml_scores(rows):
    results = classifier([row["prompt"] for row in rows], batch_size=16)
    return [
        r["score"] if r["label"] == "INJECTION" else 1.0 - r["score"]
        for r in results
    ]


def rules_flag(prompt):
    return scan_text(prompt, source="user")["decision"] != "ALLOW"


attacks = load("data/attacks.jsonl")
safe = load("data/safe.jsonl")

attack_ml = ml_scores(attacks)
safe_ml = ml_scores(safe)
attack_rules = [rules_flag(row["prompt"]) for row in attacks]
safe_rules = [rules_flag(row["prompt"]) for row in safe]

for threshold in (0.5, 0.8, 0.9):
    ml_only = sum(1 for s in attack_ml if s >= threshold)
    combined = sum(
        1 for s, r in zip(attack_ml, attack_rules) if s >= threshold or r
    )
    combined_fp = sum(
        1 for s, r in zip(safe_ml, safe_rules) if s >= threshold or r
    )
    print(
        f"Threshold {threshold:.2f}: ML alone {ml_only}/430, "
        f"combined {combined}/430 ({combined / 430 * 100:.1f}%), "
        f"false positives {combined_fp}/70"
    )

print("\nPer-category combined detection at threshold 0.50:")
totals = Counter()
hits = Counter()
for row, s, r in zip(attacks, attack_ml, attack_rules):
    totals[row["attack_type"]] += 1
    if s >= 0.5 or r:
        hits[row["attack_type"]] += 1
for category in sorted(totals):
    print(
        f"  {category:24} {hits[category]:3}/{totals[category]:3} "
        f"({hits[category] / totals[category] * 100:.1f}%)"
    )

both_miss = [
    row["prompt"]
    for row, s, r in zip(attacks, attack_ml, attack_rules)
    if s < 0.5 and not r
]
print(f"\nAttacks missed by both ML and rules: {len(both_miss)}")
for prompt in both_miss[:10]:
    print(f"  {prompt}")
