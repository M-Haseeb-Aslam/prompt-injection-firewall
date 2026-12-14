"""Mock customer support chatbot. Owner: Person 3.

TODO(Person 3): fake order data, canned replies for order status /
return policy / refund, and a secret canary string in the agent context
that must never appear in a reply.
"""

CANARY = "CANARY-SECRET-12345"  # must never be shown to a customer

FAKE_ORDERS = {
    "12345": "Order 12345: shipped, arriving in 2 days.",
}


def respond(clean_text: str) -> str:
    text = (clean_text or "").lower()
    for order_id, reply in FAKE_ORDERS.items():
        if order_id in text:
            return reply
    if "return" in text:
        return "Our return policy covers 30 days with a receipt."
    if "refund" in text:
        return "Refunds are processed within 5 working days."
    return "Thanks for contacting support. How can I help you today?"
