
import json
from pathlib import Path

import chromadb
import requests
from langchain_core.tools import tool


# Cau hinh
BASE_DIR = Path(__file__).resolve().parents[1]

VECTOR_DIR = BASE_DIR / "vector_db"

OLLAMA_URL = "http://localhost:11434/api/embed"
EMBED_MODEL = "nomic-embed-text"

COLLECTION_NAME = "cybersecurity_knowledge"

CATEGORIES = ["sigma", "mitre", "sysmon"]


def create_embedding(text: str) -> list:
    """Tao embedding bang Ollama."""

    if not text or not text.strip():
        raise ValueError("Cau truy van khong duoc rong.")

    response = requests.post(
        OLLAMA_URL,
        json={
            "model": EMBED_MODEL,
            "input": text
        },
        timeout=120
    )

    response.raise_for_status()

    data = response.json()
    embeddings = data.get("embeddings")

    if not embeddings:
        raise ValueError("Ollama khong tra ve embedding.")

    return embeddings[0]


def retrieve_knowledge(
    query: str,
    top_k: int = 2
) -> dict:
    """Truy xuat tri thuc Sigma, MITRE va Sysmon tu ChromaDB."""

    if not query or not query.strip():
        return {
            "status": "error",
            "message": "Cau truy van khong duoc rong.",
            "results": []
        }

    top_k = max(1, min(int(top_k), 5))

    try:
        client = chromadb.PersistentClient(
            path=str(VECTOR_DIR)
        )

        collection = client.get_collection(
            name=COLLECTION_NAME
        )

        if collection.count() == 0:
            return {
                "status": "empty",
                "message": "Kho tri thuc chua co du lieu.",
                "results": []
            }

        query_embedding = create_embedding(query)

        all_results = []

        for category in CATEGORIES:
            results = collection.query(
                query_embeddings=[query_embedding],
                n_results=top_k,
                where={"category": category},
                include=[
                    "documents",
                    "metadatas",
                    "distances"
                ]
            )

            documents = results.get("documents", [[]])[0]
            metadatas = results.get("metadatas", [[]])[0]
            distances = results.get("distances", [[]])[0]

            for index, document in enumerate(documents):
                metadata = metadatas[index] or {}

                all_results.append({
                    "category": category,
                    "source": metadata.get(
                        "source", "unknown"
                    ),
                    "distance": round(
                        float(distances[index]), 4
                    ),
                    "content": document[:1800]
                })

        all_results.sort(
            key=lambda item: item["distance"]
        )

        return {
            "status": "success",
            "query": query,
            "total_results": len(all_results),
            "results": all_results
        }

    except Exception as error:
        return {
            "status": "error",
            "message": (
                f"{type(error).__name__}: {error}"
            ),
            "results": []
        }


@tool("retrieve_knowledge")
def rag_search(
    query: str,
    top_k: int = 2
) -> str:
    """
    Tra cuu tri thuc Detection Engineering bang RAG.

    Su dung khi can thong tin ve Sigma Rule,
    MITRE ATT&CK, Sysmon hoac ky thuat tan cong.
    """

    result = retrieve_knowledge(
        query=query,
        top_k=top_k
    )

    return json.dumps(
        result,
        ensure_ascii=False,
        indent=2
    )


if __name__ == "__main__":
    print("KIEM THU RAG RETRIEVER")

    query = "PowerShell EncodedCommand"

    result = retrieve_knowledge(
        query=query,
        top_k=2
    )

    print(
        json.dumps(
            result,
            ensure_ascii=False,
            indent=2
        )
    )
