from pathlib import Path
import numpy as np
from dotenv import load_dotenv
from fastembed import TextEmbedding
from groq import Groq

load_dotenv()
client = Groq()
embedder = TextEmbedding(model_name="BAAI/bge-small-en-v1.5")


def load_and_chunk_playbooks(folder: str, chunk_size: int = 350, overlap: int = 50):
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


def normalize(matrix: np.ndarray) -> np.ndarray:
    norms = np.linalg.norm(matrix, axis=1, keepdims=True)
    return matrix / np.maximum(norms, 1e-12)


def build_index(chunks):
    texts = [c["text"] for c in chunks]
    vectors = np.array(list(embedder.embed(texts)), dtype=np.float32)
    return normalize(vectors)


def retrieve(query: str, chunks, index_matrix, top_k: int = 2, min_score: float = 0.55):
    q_vec = np.array(list(embedder.embed([query])), dtype=np.float32)
    q_vec = normalize(q_vec)[0]
    scores = index_matrix @ q_vec  # Cosine similarity

    ranked_idx = np.argsort(scores)[::-1][:top_k]
    results = []
    for i in ranked_idx:
        results.append((float(scores[i]), chunks[i]))

    passed = [(s, c) for s, c in results if s >= min_score]
    return results, passed


def answer_with_rag(label: str, query: str, chunks, index_matrix):
    all_top, passed = retrieve(query, chunks, index_matrix)
    print(f"\n=== {label} ===")
    print(f"Query: {query}")
    print("Top retrieved chunks:")
    for score, chunk in all_top:
        status = "USED" if score >= 0.55 else "FILTERED OUT"
        print(f"  - {chunk['id']} | cosine={score:.3f} [{status}]")

    if not passed:
        print("Answer: Insufficient playbook evidence (no chunk met the similarity threshold).")
        return

    context = "\n\n".join(f"[{c['id']}]\n{c['text']}" for _, c in passed)
    response = client.chat.completions.create(
        model="openai/gpt-oss-20b",
        messages=[
            {
                "role": "system",
                "content": (
                    "You are a SOC assistant. Answer ONLY using the provided playbook chunks. "
                    "Cite every factual claim inline using the exact bracketed chunk ID, e.g. [ssh_brute_force.md#chunk1]. "
                    "If the answer is not in the chunks, reply: 'Not covered in the provided playbooks.'"
                ),
            },
            {
                "role": "user",
                "content": f"Playbook context:\n{context}\n\nQuestion: {query}",
            },
        ],
        temperature=0.0,
        max_completion_tokens=1000,
    )
    print("\nAnswer:")
    print(response.choices[0].message.content)


chunks = load_and_chunk_playbooks("playbooks")
index_matrix = build_index(chunks)
print(f"Indexed {len(chunks)} chunks | vector dimension: {index_matrix.shape[1]}")

answer_with_rag(
    "Test 1: Grounded SSH + Service Account Query",
    "IP 198.51.100.42 brute-forced SSH and logged into the backup service account without MFA. "
    "What is our containment SLA, Slack channel, and what persistence locations must we audit?",
    chunks,
    index_matrix,
)

answer_with_rag(
    "Test 2: Out-of-Scope Hallucination Guard",
    "What is our company SLA and escalation channel for an AWS S3 ransomware attack?",
    chunks,
    index_matrix,
)
