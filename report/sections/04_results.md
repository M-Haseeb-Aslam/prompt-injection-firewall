# 4. Results

## 4.1 Overall results

We evaluated the system on 430 attack prompts and 70 safe prompts
from the PromptWall dataset. KIWI alone detected 44 of the 430
attacks, a detection rate of 10.2%, with no false positives on the
safe prompts. This confirms that KIWI is strong on structural
attacks but weak on normal English instruction attacks.

With our rules layer added, the system detected 228 of the 430
attacks, a detection rate of 53.0%, again with no false positives.
Our rules therefore detected more than five times as many attacks as
KIWI alone, without blocking any normal customer query in the
dataset. The median scanning latency stayed below 0.2 milliseconds,
so the extra layer adds almost no delay.

| Setting | Detected | Detection rate | False positives | Precision | Recall | F1 | Median latency |
|---|---|---|---|---|---|---|---|
| KIWI only | 44/430 | 10.2% | 0/70 | 100.0% | 10.2% | 18.6% | 0.024 ms |
| KIWI + rules | 228/430 | 53.0% | 0/70 | 100.0% | 53.0% | 69.3% | 0.144 ms |

## 4.2 Per-category results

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

The system is strongest on indirect injection, where hidden
instructions inside documents match both KIWI's structural checks
and our hidden-instruction rules. It is weakest on prompt
exfiltration and social engineering, because those attacks often use
polite, indirect wording that contains no clear dangerous action and
target together, so no rule matches them.

## 4.3 Missed attacks

The system still misses 202 attacks. Looking at examples from
results/missed.md, the main reasons are: attacks written as polite
requests with no override wording, attacks that build up slowly
over several messages, and attacks that ask for information in an
indirect way instead of using words like reveal or send. These are
known limits of a rule-based system, and they are discussed in the
limitations section.
