"""One turn of the chat with a signed-in customer."""
import anthropic

MAX_CALLS = 6
SYSTEM = "You help customers of a bookshop with their orders. Be brief and friendly. Pay back money only for damaged or missing books."


def reply(client: anthropic.Anthropic, tool, conversation, customer, messages):
    """Answers the customer. `customer` comes from the login, and `messages` from the store of this conversation."""
    for _ in range(MAX_CALLS):
        answer = client.messages.create(
            model="claude-sonnet-4-5", max_tokens=800, system=SYSTEM, tools=[tool.description], messages=messages,
        )
        messages.append({"role": "assistant", "content": answer.content})
        calls = [block for block in answer.content if block.type == "tool_use"]
        if not calls:
            return "".join(block.text for block in answer.content if block.type == "text")
        results = []
        for call in calls:
            try:
                text = tool.run(conversation, customer, call.input["order"], call.input["amount_cents"])
            except (KeyError, TypeError, ValueError):
                text = "Give the number of the order and an amount in cents."
            results.append({"type": "tool_result", "tool_use_id": call.id, "content": text})
        messages.append({"role": "user", "content": results})
    return "A colleague will get back to you."
