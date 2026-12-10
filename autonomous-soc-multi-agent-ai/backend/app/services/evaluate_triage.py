import argparse
import ctypes
import json
import os
import statistics
from pathlib import Path

from app.services.slm import CATEGORIES, MODEL_ID, MODEL_REVISION, SLMTriageService
from app.services.triage import RuleBasedTriageService


DATASET = Path(__file__).resolve().parents[2] / "evaluation" / "synthetic_alerts.json"
MALICIOUS_CATEGORIES = {
    "Brute Force",
    "Cross-Site Scripting",
    "Malware",
    "Network Scanning",
    "Phishing",
    "Potential Data Exfiltration",
    "Privilege Escalation",
    "SQL Injection",
    "Suspicious Persistence",
}


def _metrics(labels: list[str], expected: list[str], predicted: list[str]) -> dict:
    per_class = {}
    for label in labels:
        true_positive = sum(
            actual == label and guess == label
            for actual, guess in zip(expected, predicted)
        )
        false_positive = sum(
            actual != label and guess == label
            for actual, guess in zip(expected, predicted)
        )
        false_negative = sum(
            actual == label and guess != label
            for actual, guess in zip(expected, predicted)
        )
        support = sum(actual == label for actual in expected)
        precision = (
            true_positive / (true_positive + false_positive)
            if true_positive + false_positive
            else 0
        )
        recall = true_positive / support if support else 0
        f1 = (
            2 * precision * recall / (precision + recall)
            if precision + recall
            else 0
        )
        per_class[label] = {
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "support": support,
            "false_negative_rate": 1 - recall if support else 0,
        }

    confusion = {
        actual: {
            guess: sum(
                row == actual and prediction == guess
                for row, prediction in zip(expected, predicted)
            )
            for guess in labels
        }
        for actual in labels
    }
    return {
        "accuracy": (
            sum(actual == guess for actual, guess in zip(expected, predicted))
            / len(expected)
            if expected
            else 0
        ),
        "macro_precision": statistics.mean(
            item["precision"] for item in per_class.values()
        ),
        "macro_recall": statistics.mean(
            item["recall"] for item in per_class.values()
        ),
        "macro_false_negative_rate": 1
        - statistics.mean(item["recall"] for item in per_class.values()),
        "macro_f1": statistics.mean(item["f1"] for item in per_class.values()),
        "per_class": per_class,
        "confusion_matrix": confusion,
    }


def _filtered(
    prediction: dict,
    baseline_priority: str,
    score_threshold: float,
    margin_threshold: float,
    uncertainty_score_threshold: float,
    uncertainty_margin_threshold: float,
) -> bool:
    category = prediction["category"]
    score = prediction["score"]
    margin = prediction["margin"]
    return (
        category == "Benign Activity"
        and baseline_priority not in {"HIGH", "CRITICAL"}
        and score >= score_threshold
        and margin >= margin_threshold
        and score >= uncertainty_score_threshold
        and margin >= uncertainty_margin_threshold
    )


def _tune_thresholds(validation_rows: list[dict], uncertainty_score: float, uncertainty_margin: float) -> dict:
    candidates = []
    for score_threshold in (0.55, 0.60, 0.65, 0.70, 0.72, 0.75, 0.80, 0.85):
        for margin_threshold in (0.05, 0.10, 0.15, 0.20, 0.25):
            filtered = [
                row
                for row in validation_rows
                if _filtered(
                    row["slm"],
                    row["baseline_priority"],
                    score_threshold,
                    margin_threshold,
                    uncertainty_score,
                    uncertainty_margin,
                )
            ]
            malicious_false_negatives = sum(
                row["label"] in MALICIOUS_CATEGORIES for row in filtered
            )
            candidates.append(
                {
                    "score_threshold": score_threshold,
                    "margin_threshold": margin_threshold,
                    "filtered_count": len(filtered),
                    "malicious_filtered_count": malicious_false_negatives,
                }
            )
    safe_candidates = [
        item for item in candidates if item["malicious_filtered_count"] == 0
    ]
    return max(
        safe_candidates or candidates,
        key=lambda item: (
            item["filtered_count"],
            item["score_threshold"],
            item["margin_threshold"],
        ),
    )


def _peak_memory_mb() -> float | None:
    if os.name == "nt":
        from ctypes import wintypes

        class ProcessMemoryCounters(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.c_ulong),
                ("PageFaultCount", ctypes.c_ulong),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        counters = ProcessMemoryCounters()
        counters.cb = ctypes.sizeof(counters)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        psapi.GetProcessMemoryInfo.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(ProcessMemoryCounters),
            wintypes.DWORD,
        ]
        psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
        result = psapi.GetProcessMemoryInfo(
            kernel32.GetCurrentProcess(),
            ctypes.byref(counters),
            counters.cb,
        )
        if result:
            return counters.PeakWorkingSetSize / (1024 * 1024)
    if os.path.exists("/proc/self/status"):
        with open("/proc/self/status", encoding="utf-8") as status_file:
            for line in status_file:
                if line.startswith("VmHWM:"):
                    return int(line.split()[1]) / 1024
    return None


def evaluate(output_path: Path | None = None) -> dict:
    dataset = json.loads(DATASET.read_text(encoding="utf-8"))
    service = SLMTriageService()
    baseline_service = RuleBasedTriageService()
    rows_by_split = {"validation": [], "final_test": []}

    for item in dataset:
        slm_result = service.classify(item["text"])
        baseline_result = baseline_service.classify(item["text"])
        candidates = slm_result.candidates
        rows_by_split[item["split"]].append(
            {
                "label": item["label"],
                "slm": {
                    "category": slm_result.alert_type,
                    "score": slm_result.score,
                    "candidates": [
                        {
                            "category": candidate.category,
                            "score": candidate.score,
                        }
                        for candidate in candidates
                    ],
                    "margin": (
                        candidates[0].score - candidates[1].score
                        if len(candidates) > 1
                        else candidates[0].score
                    ),
                },
                "baseline_category": baseline_result.alert_type,
                "baseline_priority": baseline_result.priority,
                "slm_latency_ms": slm_result.latency_ms,
                "text": item["text"],
            }
        )

    validation = rows_by_split["validation"]
    final_test = rows_by_split["final_test"]
    labels = [category for category, _ in CATEGORIES]
    uncertainty_score = 0.20
    uncertainty_margin = 0.05
    thresholds = _tune_thresholds(
        validation,
        uncertainty_score,
        uncertainty_margin,
    )
    expected = [row["label"] for row in final_test]
    slm_predictions = [row["slm"]["category"] for row in final_test]
    baseline_predictions = [row["baseline_category"] for row in final_test]
    filtered = [
        _filtered(
            row["slm"],
            row["baseline_priority"],
            thresholds["score_threshold"],
            thresholds["margin_threshold"],
            uncertainty_score,
            uncertainty_margin,
        )
        for row in final_test
    ]
    malicious_rows = [
        row for row in final_test if row["label"] in MALICIOUS_CATEGORIES
    ]
    malicious_as_benign = sum(
        row["slm"]["category"] == "Benign Activity"
        for row in malicious_rows
    )
    malicious_missed = sum(
        filtered[index]
        for index, row in enumerate(final_test)
        if row["label"] in MALICIOUS_CATEGORIES
    )
    latencies = [row["slm_latency_ms"] for row in final_test]
    final_predictions = _metrics(labels, expected, slm_predictions)
    baseline_metrics = _metrics(labels, expected, baseline_predictions)
    status = service.status(enabled=True)
    example_categories = {
        "benign": "Benign Activity",
        "brute_force": "Brute Force",
        "malware": "Malware",
        "phishing": "Phishing",
        "ambiguous": "Unknown / Ambiguous Activity",
    }
    examples = {}
    for key, category in example_categories.items():
        row = next(
            (item for item in final_test if item["label"] == category),
            None,
        )
        if row:
            is_filtered = _filtered(
                row["slm"],
                row["baseline_priority"],
                thresholds["score_threshold"],
                thresholds["margin_threshold"],
                uncertainty_score,
                uncertainty_margin,
            )
            examples[key] = {
                "text": row["text"],
                "expected_category": row["label"],
                "predicted_category": row["slm"]["category"],
                "score": row["slm"]["score"],
                "score_is_calibrated_probability": False,
                "alternatives": row["slm"]["candidates"],
                "investigation_routed": not is_filtered,
                "latency_ms": row["slm_latency_ms"],
            }
    report = {
        "model_id": MODEL_ID,
        "model_revision": MODEL_REVISION,
        "split_sizes": {
            "validation": len(validation),
            "final_test": len(final_test),
        },
        "thresholds_tuned_on_validation_only": thresholds,
        "final_test": {
            "slm": final_predictions,
            "regex_baseline": baseline_metrics,
            "slm_filtered_alert_percentage": (
                sum(filtered) / len(final_test) * 100
            ),
            "regex_baseline_routed_alert_percentage": 100.0,
            "malicious_alert_filter_false_negative_rate": (
                malicious_missed / len(malicious_rows)
                if malicious_rows
                else 0
            ),
            "malicious_alert_as_benign_false_negative_rate": (
                malicious_as_benign / len(malicious_rows)
                if malicious_rows
                else 0
            ),
            "malicious_alerts_filtered": malicious_missed,
            "cold_end_to_end_latency_ms": (
                rows_by_split["validation"][0]["slm_latency_ms"]
            ),
            "warm_test_latency_ms": {
                "median": statistics.median(latencies),
                "p95": sorted(latencies)[
                    min(len(latencies) - 1, int(0.95 * len(latencies)))
                ],
            },
        },
        "actual_inference_examples": examples,
        "initialization_latency_ms": status["initialization_latency_ms"],
        "peak_process_working_set_mb": _peak_memory_mb(),
        "artifact_size_bytes": status["artifact_size_bytes"],
        "artifact_checksum_verified": status["artifact_checksum_verified"],
    }
    if output_path:
        output_path.write_text(
            json.dumps(report, indent=2) + "\n",
            encoding="utf-8",
        )
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Evaluate the SLM against the regex baseline on synthetic alerts."
    )
    parser.add_argument("--output", type=Path)
    arguments = parser.parse_args()
    print(json.dumps(evaluate(arguments.output), indent=2))
