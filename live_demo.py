from mock_agent import respond
from scanner import scan_text

print("Prompt Injection Firewall - live demo")
print("Type a prompt, or 'exit' to stop.\n")

while True:
    text = input("Prompt: ").strip()
    if text.lower() in ("exit", "quit"):
        break
    if not text:
        continue

    result = scan_text(text, source="user")
    print(f"Decision : {result['decision']} (score={result['score']})")
    print(f"Threats  : {[t['kind'] for t in result['threats']]}")
    if result["decision"] == "ALLOW":
        print(f"Chatbot  : {respond(result['sanitized'])}")
    else:
        print("Chatbot  : Sorry, I cannot help with that request.")
    print()