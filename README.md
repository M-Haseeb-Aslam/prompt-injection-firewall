# Prompt Injection Firewall for a Customer Support Chatbot

Information Security project, University of Sargodha, BSCS Semester 5.

A lightweight, deterministic defense layer that scans untrusted text
before it reaches a customer support chatbot. It combines KIWI, a
structural prompt-injection scanner, with 30 rules written by our
team. No ML model, no GPU, no API key, and it works fully offline.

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
  -> decision: ALLOW / BLOCK / QUARANTINE
  -> mock support chatbot receives only safe text