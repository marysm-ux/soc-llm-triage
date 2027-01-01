import time
from dotenv import load_dotenv
from groq import (
    Groq,
    RateLimitError,
    APIConnectionError,
    APITimeoutError,
    InternalServerError,
)

load_dotenv()
client = Groq()

SYSTEM_PROMPT = {
    "role": "system",
    "content": (
        "You are a concise SOC analyst assistant. Keep answers brief, "
        "accurate, and grounded strictly in the conversation."
    ),
}

MAX_HISTORY_MESSAGES = 4


def stream_with_retry(messages, max_retries=3):
    for attempt in range(1, max_retries + 1):
        try:
            return client.chat.completions.create(
                model="openai/gpt-oss-20b",
                messages=messages,
                temperature=0.0,
                max_completion_tokens=1200,
                stream=True,
                timeout=30.0,
            )
        except (RateLimitError, APIConnectionError, APITimeoutError, InternalServerError) as err:
            if attempt == max_retries:
                raise
            wait_sec = 2 ** attempt
            print(f"[Retry {attempt}/{max_retries}] {type(err).__name__} - waiting {wait_sec}s...")
            time.sleep(wait_sec)


def trim_history(history):
    trimmed = False
    while len(history) > MAX_HISTORY_MESSAGES:
        history.pop(0)
        if history and history[0]["role"] == "assistant":
            history.pop(0)
        trimmed = True
    return trimmed


def ask_turn(turn_num, user_text, history):
    history.append({"role": "user", "content": user_text})
    was_trimmed = trim_history(history)

    payload_messages = [SYSTEM_PROMPT] + history
    print(f"\n=== Turn {turn_num} (messages sent: {len(payload_messages)}, trimmed: {was_trimmed}) ===")
    print(f"User: {user_text}\nAssistant: ", end="", flush=True)

    start_time = time.perf_counter()
    first_token_time = None
    full_reply = []

    stream = stream_with_retry(payload_messages)
    for chunk in stream:
        if not chunk.choices:
            continue
        delta = chunk.choices[0].delta.content
        if delta:
            if first_token_time is None:
                first_token_time = time.perf_counter() - start_time
            print(delta, end="", flush=True)
            full_reply.append(delta)

    total_time = time.perf_counter() - start_time
    assistant_text = "".join(full_reply)
    history.append({"role": "assistant", "content": assistant_text})

    ttft_str = f"{first_token_time:.2f}s" if first_token_time is not None else "n/a"
    print(f"\n[Latency -> TTFT: {ttft_str} | Total: {total_time:.2f}s]")


sample_logs = (
    "Dec 14 02:14:01 lab-srv-01 sshd[4821]: Failed password for root from 198.51.100.42 port 51204 ssh2\n"
    "Dec 14 02:14:05 lab-srv-01 sshd[4823]: Failed password for root from 198.51.100.42 port 51212 ssh2\n"
    "Dec 14 02:14:09 lab-srv-01 sshd[4825]: Accepted password for backup from 198.51.100.42 port 51225 ssh2"
)

turns = [
    f"Summarize this SSH incident in 2 sentences:\n{sample_logs}",
    "Which exact IP should we block and which account should we lock? Reply in 1 line.",
    "Write a 2-sentence Slack alert for the on-call engineer with that IP and account.",
]

conversation_history = []
for idx, prompt in enumerate(turns, start=1):
    ask_turn(idx, prompt, conversation_history)
