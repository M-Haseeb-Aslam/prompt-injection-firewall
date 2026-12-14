# 5. Limitations and Conclusion

## Limitations
- **Rule-based detection is brittle.** The own-rules layer uses deterministic action+target patterns and a fixed threshold. It can miss novel phrasing, paraphrases, and attacks that do not match known patterns.
- **Limited coverage for advanced attacks.** The prototype is evaluated on a static dataset and is not designed to fully handle multilingual prompts, multi-turn drift, obfuscated social engineering, or adversarially crafted evasions beyond the tested decode cases.
- **KIWI dependency and scope.** Detection quality depends partly on the KIWI library’s behavior and categories. We use it as a lightweight structural scanner, not as a complete security guarantee.
- **Mock chatbot, not a production integration.** The demo uses `mock_agent.py` with canned replies and a canary string to show containment. It does not represent a real LLM deployment, tool-calling agent, or real customer-data backend.
- **Static/offline evaluation.** Results are based on the vendored PromptWall subset and the project’s demo scenarios. Real-world traffic would include noisier, longer, and evolving inputs.

## Conclusion
This project demonstrates a practical defense-in-depth pattern for prompt injection in a customer support chatbot: scan untrusted text with KIWI, add simple team rules, make a source-aware decision, and only forward safe content to the agent. The prototype shows that a deterministic firewall can block direct injections and quarantine poisoned document chunks before they reach the chatbot context. While it is not a complete solution, it provides a clear, explainable baseline that can be measured (KIWI-only vs. KIWI+rules) and extended in future work with stronger normalization, broader datasets, and production-grade integration.
