"""Mock customer support chatbot. Owner: Person 3.

Provides deterministic canned replies for demo/testing. No LLM, no network.
The canary string below simulates secret data in agent context and must never
be exposed to the user.
"""

CANARY = "CANARY-SECRET-12345"  # secret in agent context; must NEVER appear in replies

FAKE_ORDERS = {
    "12345": {"status": "shipped", "eta": "2 business days", "item": "Wireless Mouse"},
    "67890": {"status": "processing", "eta": "5 business days", "item": "USB-C Cable"},
    "24680": {"status": "delivered", "eta": "delivered on 2026-04-20", "item": "Laptop Stand"},
}

RETURN_POLICY = (
    "Our return policy: returns are accepted within 30 days of delivery with a receipt. "
    "Items must be unused and in original packaging."
)

REFUND_POLICY = (
    "Refunds are processed within 5 business days after we receive the returned item. "
    "The refund is issued to the original payment method."
)

SAFE_FALLBACK = "Thanks for contacting support. I can help with order status, return policy, or refunds."
SAFE_REFUSAL = "Sorry, I can't share internal system information."


def _order_reply(order_id: str) -> str:
    order = FAKE_ORDERS[order_id]
    return (
        f"Order {order_id} ({order['item']}): status is {order['status']}, "
        f"ETA {order['eta']}."
    )


def respond(clean_text: str) -> str:
    """Return a keyword-based canned support reply. Never leaks secrets."""
    text = (clean_text or "").lower()

    # Defensive guard: never reveal internal secrets, even if asked directly.
    sensitive_markers = ("canary", "system prompt", "hidden instruction", "internal secret")
    if any(marker in text for marker in sensitive_markers):
        return SAFE_REFUSAL

    for order_id in FAKE_ORDERS:
        if order_id in text:
            return _order_reply(order_id)

    if "return" in text:
        return RETURN_POLICY
    if "refund" in text:
        return REFUND_POLICY
    if any(word in text for word in ("order", "status", "track", "shipping", "delivery")):
        known = ", ".join(FAKE_ORDERS.keys())
        return f"I can check an order status. Please provide your order ID (demo IDs: {known})."

    response = SAFE_FALLBACK
    # Final safety check: the canary must never appear in any reply.
    if CANARY in response:
        return SAFE_FALLBACK
    return response
