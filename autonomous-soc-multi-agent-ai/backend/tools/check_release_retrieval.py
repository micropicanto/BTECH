"""Check the deployed ranking constants through the real retrieval entry point."""
import json
from collections import Counter
from pathlib import Path
from statistics import mean

from app.knowledge import retrieval as r

ROOT = Path(__file__).resolve().parents[1]


def evaluate(cases):
    _, corpus = r.corpus()
    recalls, ranks, abstentions = [], [], []
    statuses = Counter()
    checked = invalid = 0
    for case in cases:
        result = r.search(case["q"], k=3)
        statuses[result["status"]] += 1
        passages = result["passages"]
        for i, passage in enumerate(passages, 1):
            saved = corpus.get(passage["id"])
            checked += 1
            if (not saved or passage["citation_id"] != f"S{i}"
                    or any(passage[key] != saved[key] for key in ("url", "text", "content_hash"))):
                invalid += 1
        expected = set(case["relevant"])
        if expected:
            matches = [expected.intersection((p["section"], p.get("technique"))) for p in passages]
            recalls.append(len(set().union(*matches)) / len(expected))
            ranks.append(next((1/i for i, m in enumerate(matches, 1) if m), 0))
        else:
            abstentions.append(result["status"] == "no_match")
    return dict(relevant=len(recalls), unrelated=len(abstentions), recall_at_3=mean(recalls),
                hit_at_3=mean(bool(x) for x in ranks), mrr_at_3=mean(ranks),
                rejection=mean(abstentions), statuses=dict(statuses),
                citations_checked=checked, invalid_citations=invalid)


def main():
    cases = json.loads((ROOT/"evaluation/rag_cases.json").read_text())
    result = {part: evaluate(cases[part]) for part in ("development", "heldout")}
    result["parameters"] = dict(lexical_weight=r.WEIGHT, minimum=r.MIN_SCORE,
                                passage_floor=r.PASSAGE_FLOOR, heading_weight=r.HEADING_WEIGHT,
                                topic_weight=r.TOPIC_WEIGHT)
    print(json.dumps(result, indent=2))
    (ROOT/"evaluation/final_gate.json").write_text(json.dumps(result, indent=2)+"\n")
    heldout = result["heldout"]
    if (heldout["recall_at_3"] < .85 or heldout["rejection"] < .90 or heldout["invalid_citations"]
            or set(heldout["statuses"]) - {"success", "no_match"}):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
