"""Build the small, revision-bound semantic index of analyst-facing headings."""
import json

from app.knowledge.encoder import encoder
from app.knowledge.retrieval import MANIFEST, corpus


def main():
    revision, rows = corpus()
    vectors = {}
    for key, row in rows.items():
        heading = row["title"] if row.get("technique") else row["section"].split(" · ")[0]
        vectors[key] = [round(x, 6) for x in encoder.encode(heading)]
    index = {"revision": revision, "vectors": vectors}
    MANIFEST.with_name("heading_vectors.json").write_text(
        json.dumps(index, separators=(",", ":")) + "\n", encoding="utf-8"
    )


if __name__ == "__main__":
    main()
