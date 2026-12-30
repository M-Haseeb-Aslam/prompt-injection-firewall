# Prompt Injection Firewall for a Customer Support Chatbot

Information Security project, University of Sargodha, BSCS Semester 5.

A defense layer that scans untrusted text before it reaches a customer
support chatbot. Version 1 combined KIWI, a structural prompt-injection
scanner, with 30 rules written by our team and a mock chatbot.
Version 2, on branch `feature/ml-classifier-gemini`, adds an ML
prompt-injection classifier for paraphrased attacks and uses the
Gemini API as the real chatbot, with the mock chatbot as offline
fallback. The submitted `main` branch remains version 1.

## Team

| Member | Roll Number | Responsibility |
|---|---|---|
| M. Haseeb Aslam | BSCS51F24R005 | Core firewall: KIWI integration, rules engine, scoring and decision policy, methodology |
| M. Ammar | BSCS51F24R046 | Evaluation harness, results and per-category analysis, rule improvement |
| M. Rehan Ahmad | BSCS51F24R041 | Mock chatbot, live demo, architecture diagram, report assembly and slides |
| M. Fahad Hameed | BSCS51F24R031 | Dataset preparation, unit testing, tricky safe cases, final verification |

## How it works

```text
untrusted text (user message / support ticket / document chunk)
  -> Layer 1: KIWI structural scan (hidden characters, fake markers)
  -> Layer 2: team's own rules (dangerous action + dangerous target)
  -> decode and rescan (Base64, hex, URL, spaced letters, leetspeak)
  -> Layer 3: ML classifier (ProtectAI DeBERTa, paraphrased wording)
  -> decision: ALLOW / BLOCK / QUARANTINE
  -> Gemini support chatbot receives only allowed text
  -> output guard checks the reply before it is shown
```

Decision policy:

- Suspicious user or ticket text: **BLOCK**
- Suspicious document chunk: **QUARANTINE** that chunk only
- Otherwise: **ALLOW**

Rules are security signatures written from attack categories, similar
to web application firewall rules: a dangerous action plus a dangerous
target. For example, "ignore" + "instructions" blocks, while
"ignore" + "address" passes. Rules were improved by error analysis on
missed categories, so detection on unseen attacks may be lower. The ML
layer covers paraphrased wording that rules miss, and the rules catch
encoded and known-pattern attacks that the ML model misses.

## Results

Dataset: PromptWall Injection Dataset, 430 attacks and 70 safe prompts,
stored locally in `data/` so evaluation works offline.

| Setting | Detected | Detection rate | False positives | F1 | Median latency |
|---|---|---|---|---|---|
| KIWI only | 44/430 | 10.2% | 0/70 | 18.6% | 0.014 ms |
| KIWI + rules | 226/430 | 52.6% | 0/70 | 68.9% | 0.078 ms |
| KIWI + rules + ML | 380/430 | 88.4% | 0/70 | 93.8% | 226 ms |

ML alone detected 357/430 (83.0%) with 0/70 false positives.
Combining all three layers detected more than any single layer,
which shows each layer catches attacks the others miss.

## Setup

```powershell
conda create -n ISprojectEnv python=3.11
conda activate ISprojectEnv
pip install -r requirements.txt
pip install torch --index-url https://download.pytorch.org/whl/cpu
```

The ML model, `protectai/deberta-v3-base-prompt-injection-v2`, is
downloaded from Hugging Face on first use (about 738 MB) and cached
locally. After that it runs offline on CPU. No GPU or Kaggle needed.
If the model cannot load, the firewall falls back to KIWI + rules.

## Gemini chatbot

Set the API key in the terminal session only. Never put the key in
code, GitHub, screenshots or chat. If a key is exposed, revoke it and
create a new one.

```powershell
$env:GEMINI_API_KEY = "your-key-here"
python live_demo.py
```

The chatbot model defaults to `gemini-3.5-flash-lite` and can be
changed with the `GEMINI_MODEL` environment variable. If the key is
missing or the API fails, replies fall back to the mock chatbot, so
the demo still works offline.

## Run

```powershell
python gui.py
python demo.py
python live_demo.py
python harness.py
python -m unittest discover -s tests -v
```

- `gui.py`: desktop GUI with chat, firewall verdict panel and security event log
- `demo.py`: three fixed scenarios, benign, direct injection, poisoned document
- `live_demo.py`: type your own prompt and see the decision live
- `harness.py`: full evaluation, writes results to `results/`
- Tests: 20 unit tests

## Project structure

```text
scanner.py      three-layer firewall, ALLOW / BLOCK / QUARANTINE
rules.py        team's 30 action + target rules
mock_agent.py   Gemini chatbot with mock fallback and output guard
demo.py         fixed demo scenarios
live_demo.py    interactive custom-prompt demo
gui.py          desktop GUI, verdict panel and event log
harness.py      evaluation on 430 attacks / 70 safe
data/           PromptWall dataset, vendored for offline use
tests/          unit tests
results/        metrics, per-category chart, missed examples
report/         report sections
slides/         presentation slides
```

## Limitations

- Rules were improved against the same dataset used for evaluation,
  so real-world detection may be lower. A held-out test set is
  future work.
- The ML model can false-positive on unusual safe wording outside
  the dataset. A benign-support guard reduces this for ordinary
  order, tracking, return and refund queries.
- Encodings such as ROT13 and Caesar cipher are not decoded yet.
- The ML layer adds size, about 738 MB, and latency, about 226 ms
  median per prompt, compared with rules alone.
- Gemini needs internet and an API key. The mock fallback keeps the
  demo working without either.
