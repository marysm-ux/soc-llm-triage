import json
from dotenv import load_dotenv
from groq import Groq

load_dotenv()
client = Groq()

# 1. Local Python tools (mock threat intel and IAM directory - zero external calls)
def check_ip_reputation(ip_address: str) -> dict:
    mock_intel = {
        "198.51.100.42": {
            "ip": "198.51.100.42",
            "reputation": "malicious",
            "category": "known_ssh_brute_force_source",
            "confidence": "high",
        },
        "192.0.2.15": {
            "ip": "192.0.2.15",
            "reputation": "benign",
            "category": "internal_devops_subnet",
            "confidence": "high",
        },
    }
    return mock_intel.get(
        ip_address,
        {"ip": ip_address, "reputation": "unknown", "category": "unlisted", "confidence": "low"},
    )

def get_account_privilege(username: str) -> dict:
    mock_iam = {
        "backup": {"username": "backup", "role": "service_account", "privilege": "high", "mfa_enabled": False},
        "devops": {"username": "devops", "role": "engineer", "privilege": "medium", "mfa_enabled": True},
        "root": {"username": "root", "role": "superuser", "privilege": "critical", "mfa_enabled": False},
    }
    return mock_iam.get(
        username,
        {"username": username, "role": "unknown", "privilege": "unknown", "mfa_enabled": False},
    )

TOOL_REGISTRY = {
    "check_ip_reputation": check_ip_reputation,
    "get_account_privilege": get_account_privilege,
}

# 2. Tool schemas exposed to the LLM
TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "check_ip_reputation",
            "description": "Look up whether an IP address is benign, unknown, or malicious in internal threat intel.",
            "parameters": {
                "type": "object",
                "properties": {
                    "ip_address": {"type": "string", "description": "IPv4 address found in the logs."}
                },
                "required": ["ip_address"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_account_privilege",
            "description": "Check an account's role, privilege level, and whether MFA is enabled.",
            "parameters": {
                "type": "object",
                "properties": {
                    "username": {"type": "string", "description": "Username observed in the logs."}
                },
                "required": ["username"],
            },
        },
    },
]

def investigate_logs(logs: str):
    messages = [
        {
            "role": "system",
            "content": (
                "You are a SOC analyst. Before deciding severity, always use your tools to check "
                "the reputation of suspicious IPs and the privilege/MFA status of any logged-in accounts. "
                "Then provide a concise incident verdict and remediation list."
            ),
        },
        {"role": "user", "content": f"Investigate these SSH logs:\n{logs}"},
    ]

    total_tokens = 0

    for step in range(1, 5):
        response = client.chat.completions.create(
            model="openai/gpt-oss-20b",
            messages=messages,
            tools=TOOLS,
            tool_choice="auto",
            temperature=0.0,
            max_completion_tokens=1500,
        )
        total_tokens += response.usage.total_tokens
        msg = response.choices[0].message

        if msg.tool_calls:
            messages.append({
                "role": "assistant",
                "content": msg.content or "",
                "tool_calls": [
                    {
                        "id": tc.id,
                        "type": "function",
                        "function": {
                            "name": tc.function.name,
                            "arguments": tc.function.arguments,
                        },
                    }
                    for tc in msg.tool_calls
                ],
            })

            for tc in msg.tool_calls:
                fn_name = tc.function.name
                fn_args = json.loads(tc.function.arguments or "{}")
                print(f"[Step {step} | TOOL CALL] {fn_name}({fn_args})")

                if fn_name in TOOL_REGISTRY:
                    result = TOOL_REGISTRY[fn_name](**fn_args)
                else:
                    result = {"error": f"Unknown tool: {fn_name}"}

                print(f"[Step {step} | TOOL RESULT] {result}")
                messages.append({
                    "role": "tool",
                    "tool_call_id": tc.id,
                    "name": fn_name,
                    "content": json.dumps(result),
                })
        else:
            print("\n=== FINAL VERDICT ===")
            print(msg.content)
            print(f"\nTotal tokens across loop: {total_tokens}")
            return

    print("Stopped: reached maximum tool-calling steps.")

sample_logs = """
Dec 14 02:14:01 lab-srv-01 sshd[4821]: Failed password for root from 198.51.100.42 port 51204 ssh2
Dec 14 02:14:05 lab-srv-01 sshd[4823]: Failed password for root from 198.51.100.42 port 51212 ssh2
Dec 14 02:14:09 lab-srv-01 sshd[4825]: Accepted password for backup from 198.51.100.42 port 51225 ssh2
"""

investigate_logs(sample_logs)
