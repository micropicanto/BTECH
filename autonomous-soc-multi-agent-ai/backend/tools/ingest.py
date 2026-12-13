"""Offline operator command. Requires an explicitly configured local or approved vector store."""
from app.knowledge.retrieval import ingest, status
import json

if __name__ == "__main__":
    print(json.dumps({"inserted":ingest(), "index":status()}, indent=2))
