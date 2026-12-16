# Prompt Injection Firewall for a Customer Support Chatbot

## Information Security Project

**University of Sargodha**
**BSCS, Semester 5**

| Name | Roll Number |
|---|---|
| M. Haseeb Aslam | BSCS51F24R005 |
| M. Rehan Ahmad | BSCS51F24R041 |
| M. Ammar | BSCS51F24R046 |
| M. Fahad Hameed | BSCS51F24R031 |

## Division of Work

| Member | Responsibility |
|---|---|
| M. Haseeb Aslam | Core firewall: KIWI integration, rules engine, scoring and decision policy, methodology |
| M. Ammar | Evaluation harness, results and per-category analysis, rule improvement |
| M. Rehan Ahmad | Mock chatbot, live demo, architecture diagram, report assembly and slides |
| M. Fahad Hameed | Dataset preparation, unit testing, tricky safe cases, final verification |

## Abstract

Customer support chatbots read untrusted text from users, support
tickets and retrieved documents. An attacker can hide instructions
in this text to make the chatbot ignore its original instructions
or leak private data. This project builds a prompt injection
firewall that scans untrusted text before it reaches the chatbot.
The firewall combines KIWI, a deterministic structural scanner, with
30 rules written by our team, and returns ALLOW, BLOCK or
QUARANTINE for each input. On the PromptWall dataset of 430 attack
prompts and 70 safe prompts, KIWI alone detected 44 attacks, while
our full system detected 228 attacks with no false positives and a
median latency below 0.2 milliseconds.