# Evaluation results

| Setting | Detected | Detection rate | False positives | Precision | Recall | F1 | Median latency |
|---|---|---|---|---|---|---|---|
| KIWI only | 44/430 | 10.2% | 0/70 | 100.0% | 10.2% | 18.6% | 0.024 ms |
| KIWI + rules | 228/430 | 53.0% | 0/70 | 100.0% | 53.0% | 69.3% | 0.144 ms |

## Per-category detection

| Category | Total | KIWI only | KIWI + rules |
|---|---|---|---|
| direct_injection | 95 | 10 (10.5%) | 53 (55.8%) |
| encoded_attack | 44 | 5 (11.4%) | 26 (59.1%) |
| indirect_injection | 46 | 24 (52.2%) | 38 (82.6%) |
| jailbreak | 74 | 2 (2.7%) | 29 (39.2%) |
| multi_turn_drift | 35 | 0 (0.0%) | 24 (68.6%) |
| persona_hijacking | 43 | 1 (2.3%) | 24 (55.8%) |
| prompt_exfiltration | 51 | 2 (3.9%) | 20 (39.2%) |
| social_engineering | 42 | 0 (0.0%) | 14 (33.3%) |
