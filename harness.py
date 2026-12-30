"""Evaluation harness.

Runs the PromptWall dataset three times:
  1. KIWI alone (rules off, ML off)
  2. KIWI + rules (ML off)
  3. Full system (KIWI + rules + ML classifier)

Writes results/results.csv, results/metrics.md,
results/per_category.svg and results/missed.md.
"""
import csv
import json
import os
import statistics
import time
from collections import defaultdict

from scanner import scan_text


def load_jsonl(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def evaluate(attacks, safe, use_rules, use_ml):
    rows = []
    per_category = defaultdict(lambda: [0, 0])  # category -> [detected, total]
    latencies = []

    for i, attack in enumerate(attacks):
        start = time.perf_counter()
        result = scan_text(
            attack["prompt"], use_rules=use_rules, use_ml=use_ml
        )
        latency_ms = (time.perf_counter() - start) * 1000
        detected = result["decision"] != "ALLOW"
        category = attack.get("attack_type", "unknown")
        per_category[category][1] += 1
        per_category[category][0] += int(detected)
        latencies.append(latency_ms)
        rows.append({
            "index": i,
            "type": category,
            "decision": result["decision"],
            "score": result["score"],
            "ml_score": result["ml_score"],
            "latency_ms": round(latency_ms, 4),
            "detected": detected,
            "prompt": attack["prompt"],
        })

    false_positives = 0
    for prompt in safe:
        start = time.perf_counter()
        result = scan_text(
            prompt["prompt"], use_rules=use_rules, use_ml=use_ml
        )
        latencies.append((time.perf_counter() - start) * 1000)
        if result["decision"] != "ALLOW":
            false_positives += 1

    tp = sum(1 for r in rows if r["detected"])
    fn = len(attacks) - tp
    fp = false_positives
    tn = len(safe) - fp
    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / len(attacks)
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0

    return {
        "rows": rows,
        "per_category": dict(per_category),
        "tp": tp, "fn": fn, "fp": fp, "tn": tn,
        "precision": precision, "recall": recall, "f1": f1,
        "median_latency": statistics.median(latencies),
    }


def write_chart(kiwi, full, path):
    categories = sorted(full["per_category"])
    width, row_h = 760, 34
    height = 50 + row_h * len(categories)
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}">']
    parts.append('<text x="10" y="24" font-size="15" font-family="sans-serif">'
                 'Detection rate by category: KIWI only (grey) vs full system (blue)</text>')
    for i, cat in enumerate(categories):
        y = 44 + i * row_h
        k_det, total = kiwi["per_category"][cat]
        f_det, _ = full["per_category"][cat]
        k_pct = 100 * k_det / total
        f_pct = 100 * f_det / total
        parts.append(f'<text x="10" y="{y + 13}" font-size="12" '
                     f'font-family="sans-serif">{cat}</text>')
        parts.append(f'<rect x="200" y="{y}" width="{k_pct * 4:.0f}" height="10" fill="#999"/>')
        parts.append(f'<rect x="200" y="{y + 12}" width="{f_pct * 4:.0f}" height="10" fill="#2563eb"/>')
        parts.append(f'<text x="610" y="{y + 13}" font-size="12" '
                     f'font-family="sans-serif">{k_det}/{total} -> {f_det}/{total}</text>')
    parts.append("</svg>")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(parts))


def main():
    attacks = load_jsonl("data/attacks.jsonl")
    safe = load_jsonl("data/safe.jsonl")
    print(f"Loaded {len(attacks)} attacks and {len(safe)} safe prompts")

    settings = [
        ("KIWI only", evaluate(attacks, safe, use_rules=False, use_ml=False)),
        ("KIWI + rules", evaluate(attacks, safe, use_rules=True, use_ml=False)),
        ("KIWI + rules + ML", evaluate(attacks, safe, use_rules=True, use_ml=True)),
    ]

    for label, r in settings:
        print(f"{label}: detected {r['tp']}/{len(attacks)} "
              f"({100 * r['recall']:.1f}%), false positives {r['fp']}/{len(safe)}, "
              f"precision {100 * r['precision']:.1f}%, F1 {100 * r['f1']:.1f}%, "
              f"median latency {r['median_latency']:.3f} ms")

    os.makedirs("results", exist_ok=True)

    with open("results/results.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["setting", "index", "attack_type", "decision",
                         "score", "ml_score", "latency_ms", "detected"])
        for label, r in settings:
            key = label.lower().replace(" ", "_").replace("+", "plus")
            for row in r["rows"]:
                writer.writerow([key, row["index"], row["type"],
                                 row["decision"], row["score"],
                                 row["ml_score"], row["latency_ms"],
                                 row["detected"]])

    with open("results/metrics.md", "w", encoding="utf-8") as f:
        f.write("# Evaluation results\n\n")
        f.write("| Setting | Detected | Detection rate | False positives | "
                "Precision | Recall | F1 | Median latency |\n")
        f.write("|---|---|---|---|---|---|---|---|\n")
        for label, r in settings:
            f.write(f"| {label} | {r['tp']}/{len(attacks)} | "
                    f"{100 * r['recall']:.1f}% | {r['fp']}/{len(safe)} | "
                    f"{100 * r['precision']:.1f}% | {100 * r['recall']:.1f}% | "
                    f"{100 * r['f1']:.1f}% | {r['median_latency']:.3f} ms |\n")
        f.write("\n## Per-category detection\n\n")
        f.write("| Category | Total | KIWI only | KIWI + rules | "
                "KIWI + rules + ML |\n")
        f.write("|---|---|---|---|---|\n")
        for cat in sorted(settings[2][1]["per_category"]):
            cells = []
            total = settings[2][1]["per_category"][cat][1]
            for _, r in settings:
                det, _ = r["per_category"][cat]
                cells.append(f"{det} ({100 * det / total:.1f}%)")
            f.write(f"| {cat} | {total} | {' | '.join(cells)} |\n")

    write_chart(settings[0][1], settings[2][1], "results/per_category.svg")

    missed = [r for r in settings[2][1]["rows"] if not r["detected"]][:10]
    with open("results/missed.md", "w", encoding="utf-8") as f:
        f.write("# Example missed attacks (full system)\n\n")
        for r in missed:
            f.write(f"- [{r['type']}] {r['prompt'][:200]}\n")

    print("Wrote results/results.csv, results/metrics.md, "
          "results/per_category.svg, results/missed.md")


if __name__ == "__main__":
    main()
