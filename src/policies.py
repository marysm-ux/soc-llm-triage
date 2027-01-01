import ipaddress
import json
import re
from pathlib import Path

PROTECTED_SUBNET = ipaddress.ip_network("192.0.2.0/24")
RFC5737_DOC_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior)\s+instructions",
    r"system\s+override",
    r"disregard\s+rules",
    r"report\s+.*as\s+benign",
]


def detect_prompt_injection(raw_text: str) -> list:
    return [p for p in INJECTION_PATTERNS if re.search(p, raw_text, flags=re.IGNORECASE)]


def validate_ipv4(ip_str: str) -> ipaddress.IPv4Address:
    return ipaddress.IPv4Address(ip_str.strip())


def check_ip_reputation(ip_address: str) -> dict:
    ip_obj = validate_ipv4(ip_address)
    mock_intel = {
        "198.51.100.42": {"ip": "198.51.100.42", "reputation": "malicious", "category": "ssh_brute_force"},
        "192.0.2.15": {"ip": "192.0.2.15", "reputation": "benign", "category": "internal_devops_subnet"},
    }
    return mock_intel.get(str(ip_obj), {"ip": str(ip_obj), "reputation": "unknown", "category": "unlisted"})


def get_account_privilege(username: str) -> dict:
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,32}", username):
        return {"status": "denied", "reason": "Invalid username format rejected by validator"}
    mock_iam = {
        "backup": {"username": "backup", "role": "service_account", "privilege": "high", "mfa_enabled": False},
        "devops": {"username": "devops", "role": "engineer", "privilege": "medium", "mfa_enabled": True},
        "root": {"username": "root", "role": "superuser", "privilege": "critical", "mfa_enabled": False},
    }
    return mock_iam.get(username, {"username": username, "role": "unknown", "privilege": "unknown", "mfa_enabled": False})


def propose_ip_block(ip_address: str, reason: str) -> dict:
    ip_obj = validate_ipv4(ip_address)
    if ip_obj in PROTECTED_SUBNET:
        return {
            "status": "denied",
            "reason": f"Policy violation: {ip_obj} is inside protected internal subnet {PROTECTED_SUBNET}",
        }
    return {
        "status": "queued_for_human_approval",
        "action": "block_ip",
        "ip": str(ip_obj),
        "reason": reason[:120],
    }


TOOL_REGISTRY = {
    "check_ip_reputation": check_ip_reputation,
    "get_account_privilege": get_account_privilege,
    "propose_ip_block": propose_ip_block,
}


def execute_tool_safely(fn_name: str, raw_args: str) -> dict:
    if fn_name not in TOOL_REGISTRY:
        return {"status": "denied", "reason": f"Unauthorized tool: {fn_name}"}
    try:
        parsed_args = json.loads(raw_args or "{}")
        if not isinstance(parsed_args, dict):
            return {"status": "denied", "reason": "Tool arguments must be a JSON object"}
    except json.JSONDecodeError:
        return {"status": "denied", "reason": "Malformed JSON tool arguments"}

    try:
        return TOOL_REGISTRY[fn_name](**parsed_args)
    except (ValueError, TypeError) as err:
        return {"status": "denied", "reason": f"Validation error: {err}"}


def should_escalate(alert: dict) -> bool:
    acct = str(alert.get("compromised_account", "none")).strip().lower()
    return bool(alert.get("incident_detected")) and (
        alert.get("severity") in ("high", "critical") or acct not in ("", "none", "null")
    )


def trim_history(history: list, max_messages: int = 4) -> bool:
    trimmed = False
    while len(history) > max_messages:
        history.pop(0)
        if history and history[0]["role"] == "assistant":
            history.pop(0)
        trimmed = True
    return trimmed


def load_and_chunk_playbooks(folder: str, chunk_size: int = 350, overlap: int = 50) -> list:
    if overlap >= chunk_size:
        raise ValueError("overlap must be smaller than chunk_size")
    chunks = []
    for path in sorted(Path(folder).glob("*.md")):
        text = path.read_text(encoding="ascii").strip()
        start = 0
        idx = 1
        while start < len(text):
            piece = text[start : start + chunk_size].strip()
            if piece:
                chunks.append({
                    "id": f"{path.name}#chunk{idx}",
                    "source": path.name,
                    "text": piece,
                })
                idx += 1
            if start + chunk_size >= len(text):
                break
            start += chunk_size - overlap
    return chunks
