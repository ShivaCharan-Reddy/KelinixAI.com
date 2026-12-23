"""Made-up sample: a support chat. Contains deliberate waste. Do not deploy."""
import json

from anthropic import Anthropic

client = Anthropic()
MODEL = "claude-sonnet-5-6"


def load_prompt():
    with open("prompts/support.txt", encoding="utf-8") as handle:
        return handle.read()


def chat(questions, order):
    """Answers one customer until they stop asking."""
    messages = [{"role": "user", "content": "My order: " + json.dumps(order, indent=2)}]
    answers = []
    for question in questions:
        messages.append({"role": "user", "content": question})
        reply = client.messages.create(
            model=MODEL,
            max_tokens=1024,
            system=load_prompt(),
            messages=messages,
        )
        messages.append({"role": "assistant", "content": reply.content[0].text})
        answers.append(reply.content[0].text)
    return answers


def tag_order(order):
    reply = client.messages.create(
        model=MODEL,
        max_tokens=20,
        messages=[{"role": "user", "content": "One word topic for: " + json.dumps(order, indent=2)}],
    )
    return reply.content[0].text


def greetings(customers):
    prompt = [{"role": "user", "content": "Write a friendly greeting for our shop."}]
    lines = []
    for customer in customers:
        reply = client.messages.create(model=MODEL, max_tokens=60, messages=prompt)
        lines.append(customer + ": " + reply.content[0].text)
    return lines


def short_chat(questions):
    """Fine: keeps only the last ten messages."""
    messages = []
    for question in questions:
        messages.append({"role": "user", "content": question})
        messages = messages[-10:]
        reply = client.messages.create(model=MODEL, max_tokens=300, messages=messages)
        messages.append({"role": "assistant", "content": reply.content[0].text})
    return messages
