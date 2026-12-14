# Prompt Injection Firewall for a Customer Support Chatbot

Information Security project. A lightweight, deterministic defense layer
(KIWI + the team's own rules) that scans untrusted text before it reaches
a customer support chatbot. No ML model, no GPU, no API key.

## Team and file ownership

| Person | Owns | Branch |
|---|---|---|
| Person 1 - Core Firewall | `scanner.py`, `rules.py`, `tests/`, `report/sections/03_methodology.md` | `feature/scanner-rules` |
| Person 2 - Evaluation | `data/`, `harness.py`, `results/`, `report/sections/04_results.md` | `feature/evaluation` |
| Person 3 - Demo and Report | `mock_agent.py`, `demo.py`, `slides/`, report sections 01, 02, 05 | `feature/demo-report` |
| Lead only | `README.md`, `requirements.txt`, `CONTRACT.md`, `.gitignore` | `main` |

Edit only your own files. Need a change in someone else's file? Ask the
owner in the group chat. See `CONTRACT.md` for the frozen interfaces.

## Setup (Windows PowerShell)

```powershell
git clone <repo-url>
cd prompt-injection-firewall
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -c "import kiwi; print('kiwi ok')"
```

## Run

```powershell
python demo.py
python harness.py
python -m unittest discover -s tests -v
```

## Git workflow

```powershell
git checkout main
git pull origin main
git checkout -b feature/<your-branch>
# work, then commit small every 45-60 minutes
git add <your-files>
git commit -m "feat(scanner): short description"
git push -u origin feature/<your-branch>
# open a pull request into main at the merge checkpoints
```

Merge checkpoints: T+2.5h first real versions, T+4h feature freeze.
After the freeze: bug fixes and report work only.
