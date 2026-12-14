# 2. Architecture

## Overview
The system is a deterministic firewall placed between untrusted input and a mock customer support chatbot. Every input is treated as untrusted until it is scanned. The implementation is split into small modules with a frozen contract (`scanner.py`, `rules.py`, `mock_agent.py`) so the team can work in parallel.

![Prompt Injection Firewall Architecture](../figures/architecture.png)

## Flow
`Untrusted text -> KIWI scan -> own rules -> decision -> mock chatbot`

1. **Untrusted input.** The input can be a direct user message (`user`), a support ticket (`ticket`), or retrieved document chunks (`document`).
2. **KIWI scan.** `scanner.py` calls `kiwi.scan_chunks()` to detect structural prompt-injection patterns. It also decodes common encoded forms (Base64, hex, URL-encoded text) and rescans decoded candidates.
3. **Own rules.** The scanner runs `rules.score_text()` on the original text, KIWI-sanitized text, and decoded variants. Rules are lightweight action+target patterns (for example, “ignore/disregard” + “instructions/system prompt”) to reduce false positives on benign support text.
4. **Decision engine.** The scanner combines KIWI/rule signals and applies a source-aware policy:
   - suspicious `user`/`ticket` input -> `BLOCK`
   - suspicious `document` chunk -> `QUARANTINE` (exclude that chunk; clean chunks may still be used)
   - otherwise -> `ALLOW`
   The result includes `decision`, `score`, `threats`, `sanitized`, and `latency_ms`.
5. **Mock chatbot.** Only allowed/sanitized content is passed to `mock_agent.respond()`. The mock agent returns canned support replies (order status, return policy, refund) and contains a canary string that must never appear in output.

## Trust Boundaries
- **Untrusted:** all user/ticket/document text, including decoded content.
- **Trusted control plane:** the scanner/rule logic and the fixed decision policy.
- **Protected asset:** the chatbot context/response path. Blocked requests get a safe refusal; quarantined chunks are removed before the mock agent sees them.
