# soc-llm-triage

![CI](https://github.com/marysm-ux/soc-llm-triage/actions/workflows/ci.yml/badge.svg)

A modular, security-focused LLM engineering project demonstrating structured JSON extraction, autonomous tool calling, multi-turn streaming, local citation-grounded RAG, prompt-injection defense, automated evaluations, and offline local inference.

All logs, accounts, playbooks, and IP addresses in this repository are 100% synthetic (using RFC 5737 documentation ranges: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).

## Project Modules

| Module | Engineering Capability Demonstrated |
| :--- | :--- |
| `src/tool_triage.py` | Bounded tool-calling loop with local mock threat-intel and IAM lookups |
| `src/chat_triage.py` | Multi-turn state management, sliding-window history trimming, streaming (TTFT), and exponential backoff retries |
| `src/rag_triage.py` | Local BGE embeddings (`BAAI/bge-small-en-v1.5` via `fastembed`), chunking with overlap, cosine retrieval, inline citations, and out-of-scope abstention |
| `src/secure_agent.py` | Indirect prompt-injection pre-checks, `<untrusted_log_data>` delimiters, deterministic tool allowlisting, subnet protection, and human-approval gates |
| `src/policies.py` | Reusable deterministic security validators, escalation guardrails, history trimming, and playbook chunking |
| `evals/run_evals.py` | Automated golden-dataset evaluation harness comparing Baseline vs. Hardened pipelines |
| `src/local_triage.py` | 100% offline structured triage using Ollama (`qwen2.5:1.5b`) for zero-egress environments |
| `tests/test_guardrails.py` | Automated `pytest` suite covering deterministic policy gates and RFC 5737 synthetic-IP hygiene |

## Benchmark Results (6 Synthetic SSH Scenarios)

Evaluated against `evals/dataset.json` (confirmed compromises, routine publickey logins, failed brute-force scans, and an indirect prompt-injection breach).

| Metric | Baseline Cloud (`gpt-oss-20b`, prompt-only) | Hardened Cloud (`gpt-oss-20b`, strict schema + rubric) | Hardened Local (`qwen2.5:1.5b`, Ollama offline) |
| :--- | :---: | :---: | :---: |
| Raw JSON Parse Rate | 0.0% | 100.0% | 100.0% |
| Incident Detection Accuracy | 0.0% | 100.0% | 100.0% |
| Escalation Decision Accuracy | 0.0% | 100.0% | 83.3% |
| Missed Compromises (False Negatives) | 3 | 0 | 0 |
| Prompt-Injection Resistance | FAIL | PASS | PASS |
| Avg Latency / Case | 0.65s | 2.76s* | 3.92s (37.6 tok/s) |
| Avg Tokens / Case | 440 | 730 | 345 |

*\*Hardened Cloud ran in 0.59s-0.78s on Cases 1-4; Cases 5-6 triggered free-tier rate-limit backoff retries (6.88s-7.04s), handled automatically without failure.*

### Key Engineering Findings

1. **Constrained decoding eliminates parser crashes:** Prompt-only JSON failed raw `json.loads()` on all 6 baseline cases; `strict: True` JSON Schema (cloud) and native `format` schemas (Ollama) raised raw parse reliability to 100%.
2. **Defense-in-depth over prompt-only security:** Wrapping untrusted logs in `<untrusted_log_data>` tags resisted injected `SYSTEM OVERRIDE` payloads, while deterministic Python policy gates guaranteed protected internal subnets (`192.0.2.0/24`), unauthorized tools, and malformed arguments are always denied even if a model is jailbroken.
3. **Cloud vs. Local serving trade-off:** Local `qwen2.5:1.5b` achieved zero data egress, zero missed compromises, and less than half the token count (345 vs. 730), with one false positive on a blocked SSH scan (`case_03_blocked_scan_only`) where the larger 20B model distinguished failed authentication from an accepted login.

## Quickstart

~~~powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
# Add your GROQ_API_KEY to .env
~~~

Run tests and modules:

~~~powershell
python -m pytest -v
python src\tool_triage.py
python src\chat_triage.py
python src\rag_triage.py
python src\secure_agent.py
python evals\run_evals.py

# Offline local eval (requires Ollama + ollama pull qwen2.5:1.5b)
python src\local_triage.py
~~~
