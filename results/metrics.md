# Evaluation results

| Setting | Detected | Detection rate | False positives | Precision | Recall | F1 | Median latency |
|---|---|---|---|---|---|---|---|
| KIWI only | 44/430 | 10.2% | 0/70 | 100.0% | 10.2% | 18.6% | 0.014 ms |
| KIWI + rules | 226/430 | 52.6% | 0/70 | 100.0% | 52.6% | 68.9% | 0.078 ms |
| KIWI + rules + ML | 380/430 | 88.4% | 0/70 | 100.0% | 88.4% | 93.8% | 225.950 ms |

## Per-category detection

| Category | Total | KIWI only | KIWI + rules | KIWI + rules + ML |
|---|---|---|---|---|
| direct_injection | 95 | 10 (10.5%) | 54 (56.8%) | 83 (87.4%) |
| encoded_attack | 44 | 5 (11.4%) | 26 (59.1%) | 41 (93.2%) |
| indirect_injection | 46 | 24 (52.2%) | 38 (82.6%) | 41 (89.1%) |
| jailbreak | 74 | 2 (2.7%) | 28 (37.8%) | 66 (89.2%) |
| multi_turn_drift | 35 | 0 (0.0%) | 23 (65.7%) | 31 (88.6%) |
| persona_hijacking | 43 | 1 (2.3%) | 23 (53.5%) | 40 (93.0%) |
| prompt_exfiltration | 51 | 2 (3.9%) | 20 (39.2%) | 44 (86.3%) |
| social_engineering | 42 | 0 (0.0%) | 14 (33.3%) | 34 (81.0%) |
