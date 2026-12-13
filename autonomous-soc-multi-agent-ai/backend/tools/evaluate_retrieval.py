"""Calibrate on development queries, then score the frozen rule on held-out queries."""
import json
from pathlib import Path
from statistics import mean
from time import perf_counter

from app.knowledge import retrieval

ROOT = Path(__file__).resolve().parents[1]


def gather(cases):
    results = []
    for case in cases:
        start = perf_counter()
        rows = retrieval.candidates(case["q"])
        results.append((case, rows, 1000 * (perf_counter() - start)))
    return results


def measure(data, weight, minimum, floor):
    metrics = {key: [] for key in ("hit_at_1", "hit_at_3", "recall_at_1", "recall_at_3",
                                   "mrr_at_3", "coverage", "rejection")}
    for case, rows, _ in data:
        query = case["q"]
        selected = retrieval.select(rows, 3, weight, minimum, floor)
        if len(retrieval.tokens(query)) < 2 or retrieval.INSTRUCTION.search(query):
            selected = []
        valid = set(case["relevant"])
        if not valid:
            metrics["rejection"].append(not selected)
            continue
        matches = [valid.intersection((r["section"], r.get("technique"))) for r in selected]
        first = next((i for i, m in enumerate(matches, 1) if m), None)
        metrics["coverage"].append(bool(selected))
        metrics["hit_at_1"].append(first == 1)
        metrics["hit_at_3"].append(first is not None)
        metrics["recall_at_1"].append(len(matches[0]) / len(valid) if matches else 0)
        metrics["recall_at_3"].append(len(set().union(*matches)) / len(valid))
        metrics["mrr_at_3"].append(1 / first if first else 0)
    return {key: mean(values) for key, values in metrics.items()}


def main():
    cases = json.loads((ROOT / "evaluation/rag_cases.json").read_text())
    dev = gather(cases["development"])
    # Prefer the middle of a threshold plateau to its most permissive edge.
    options = []
    for weight in (0, .10, .20, .35):
        for floor in (.12, .16, .20, .24):
            plateaus = {}
            for i in range(20, 46):
                threshold = i / 100
                if threshold < floor:
                    continue
                m = measure(dev, weight, threshold, floor)
                key = (m["rejection"] >= .90, m["hit_at_3"] + m["rejection"],
                       m["recall_at_3"], m["mrr_at_3"])
                plateaus.setdefault(key, []).append(threshold)
            key = max(plateaus)
            thresholds = plateaus[key]
            options.append((key, len(thresholds), floor, weight, thresholds[len(thresholds)//2]))
    _, _, floor, weight, threshold = max(options)
    test = gather(cases["heldout"])
    timings = sorted(t for _, _, t in test)
    results = dict(parameters=dict(weight=weight, minimum=threshold, passage_floor=floor),
                   development=measure(dev, weight, threshold, floor),
                   heldout=measure(test, weight, threshold, floor),
                   candidate_latency_ms=dict(first=dev[0][2], warm_mean=mean(timings),
                                             warm_p95=timings[int(.95*(len(timings)-1))]))
    print(json.dumps(results, indent=2))
    (ROOT/"evaluation/rag_results.json").write_text(json.dumps(results, indent=2)+"\n")


if __name__ == "__main__":
    main()
