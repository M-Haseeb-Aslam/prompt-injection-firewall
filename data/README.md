# Dataset (Person 2)

PromptWall Injection Dataset, Hugging Face:
`cyberec/promptwall-injection-dataset` (MIT licence).
Vendored in the repo so the demo and evaluation work offline.

- `attacks.jsonl`: 430 attack prompts, 8 categories.
  SHA-256: `13cf52a1b34b3a351ab0e2c60645524e6dc667403fcb81c00ce504345f0fa808`
- `safe.jsonl`: 70 safe prompts for false-positive testing.
  SHA-256: `4ce1d121ecf755ecd9cf5d97ee5c34d616ec1e47fe5c4dbb97cd9eb806b20a7b`

Note: safe.jsonl mixes two schemas (`label` and `attack_type="safe"`).
Load the raw JSONL files; do not use `load_dataset()`.
