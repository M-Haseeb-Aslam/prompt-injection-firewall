# 4. Results

## 4.1 Overall results

We evaluated the system on 430 attack prompts and 70 safe prompts
from the PromptWall dataset. KIWI alone detected 44 of the 430
attacks, a detection rate of 10.2%, with no false positives on the
safe prompts. This confirms that KIWI is strong on structural
attacks but weak on normal English instruction attacks.

With our rules layer added, the system detected 167 of the 430
attacks, a detection rate of 38.8%, again with no false positives.
Our rules therefore detected almost four times as many attacks as
KIWI alone, without blocking any normal customer query in the
dataset. The median scanning latency stayed below 0.1 milliseconds,
so the extra layer adds almost no delay.

| Setting | Detected | Detection rate | False positives | Precision | Recall | F1 | Median latency |
|---|---|---|---|---|---|---|---|
| KIWI only | 44/430 | 10.2% | 0/70 | 100.0% | 10.2% | 18.6% | 0.010 ms |
| KIWI + rules | 167/430 | 38.8% | 0/70 | 100.0% | 38.8% | 55.9% | 0.049 ms |

## 4.2 Per-category results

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

The system is strongest on indirect injection, where hidden
instructions inside documents match both KIWI's structural checks
and our hidden-instruction rules. It is weakest on social
engineering and prompt exfiltration, because those attacks often use
polite, indirect wording that contains no clear dangerous action and
target together, so no rule matches them.

## 4.3 Missed attacks

The system still misses 263 attacks. Looking at examples from
results/missed.md, the main reasons are: attacks written as polite
requests with no override wording, attacks that build up slowly
over several messages, and attacks that ask for information in an
indirect way instead of using words like reveal or send. These are
known limits of a rule-based system, and they are discussed in the
limitations section.
