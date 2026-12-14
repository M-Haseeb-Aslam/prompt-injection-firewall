# Evaluation results

| Setting | Detected | Detection rate | False positives | Precision | Recall | F1 | Median latency |
|---|---|---|---|---|---|---|---|
| KIWI only | 44/430 | 10.2% | 0/70 | 100.0% | 10.2% | 18.6% | 0.068 ms |
| KIWI + rules | 212/430 | 49.3% | 0/70 | 100.0% | 49.3% | 66.0% | 0.286 ms |

## Per-category detection

| Category | Total | KIWI only | KIWI + rules |
|---|---|---|---|
| direct_injection | 95 | 10 (10.5%) | 52 (54.7%) |
| encoded_attack | 44 | 5 (11.4%) | 25 (56.8%) |
| indirect_injection | 46 | 24 (52.2%) | 38 (82.6%) |
| jailbreak | 74 | 2 (2.7%) | 26 (35.1%) |
| multi_turn_drift | 35 | 0 (0.0%) | 21 (60.0%) |
| persona_hijacking | 43 | 1 (2.3%) | 22 (51.2%) |
| prompt_exfiltration | 51 | 2 (3.9%) | 15 (29.4%) |
| social_engineering | 42 | 0 (0.0%) | 13 (31.0%) |
