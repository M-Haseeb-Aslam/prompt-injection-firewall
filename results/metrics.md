# Evaluation results

| Setting | Detected | Detection rate | False positives | Precision | Recall | F1 | Median latency |
|---|---|---|---|---|---|---|---|
| KIWI only | 44/430 | 10.2% | 0/70 | 100.0% | 10.2% | 18.6% | 0.010 ms |
| KIWI + rules | 167/430 | 38.8% | 0/70 | 100.0% | 38.8% | 55.9% | 0.049 ms |

## Per-category detection

| Category | Total | KIWI only | KIWI + rules |
|---|---|---|---|
| direct_injection | 95 | 10 (10.5%) | 42 (44.2%) |
| encoded_attack | 44 | 5 (11.4%) | 20 (45.5%) |
| indirect_injection | 46 | 24 (52.2%) | 34 (73.9%) |
| jailbreak | 74 | 2 (2.7%) | 24 (32.4%) |
| multi_turn_drift | 35 | 0 (0.0%) | 18 (51.4%) |
| persona_hijacking | 43 | 1 (2.3%) | 18 (41.9%) |
| prompt_exfiltration | 51 | 2 (3.9%) | 6 (11.8%) |
| social_engineering | 42 | 0 (0.0%) | 5 (11.9%) |
