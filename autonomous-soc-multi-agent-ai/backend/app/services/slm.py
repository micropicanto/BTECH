from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
from threading import Lock, Timer
from time import perf_counter

from app.core.config import settings
from app.services.triage_types import TriageCandidate, TriageResult


MODEL_ID = "MoritzLaurer/deberta-v3-xsmall-zeroshot-v1.1-all-33"
MODEL_REVISION = "262ae02f29173eec1c250f90804dc7edc677dcff"
MODEL_LICENSE = "MIT"
MODEL_SHA256 = "1fbf78872ceab4e8003eaa0696896008c019d5a239be734c5d6230f312ad480e"
TOKENIZER_SHA256 = "05402ffae6dd382a8491b1d29bfc139bec5d332662e86a026f433ce54c25c202"
MODEL_SIZE_BYTES = 87_246_195

MODEL_DIR = (
    Path(__file__).resolve().parents[2]
    / "models"
    / "deberta-v3-xsmall-zeroshot-v1.1-all-33"
)

CATEGORIES = (
    (
        "Benign Activity",
        "routine, authorized administrative or user activity with no "
        "reported security impact, such as approved maintenance or expected "
        "authentication",
    ),
    (
        "Brute Force",
        "repeated unsuccessful or suspicious authentication attempts, "
        "password guessing, or attempts to gain access to an account",
    ),
    (
        "Malware",
        "a malicious program, trojan, ransomware, malicious file, or endpoint "
        "malware detection",
    ),
    (
        "Network Scanning",
        "reconnaissance that probes hosts, ports, services, or network ranges "
        "to discover exposed systems",
    ),
    (
        "Potential Data Exfiltration",
        "suspicious transfer of sensitive or unusually large amounts of data "
        "to an external or unauthorized destination",
    ),
    (
        "Privilege Escalation",
        "an account or process unexpectedly obtains higher permissions or "
        "changes access privileges",
    ),
    (
        "Suspicious Persistence",
        "an unexpected mechanism is created to maintain access, such as a "
        "new service, scheduled task, startup entry, or autorun",
    ),
    (
        "Phishing",
        "a deceptive email or message attempts to steal credentials or "
        "deliver a malicious link or attachment",
    ),
    (
        "SQL Injection",
        "an application request attempts to manipulate a database query "
        "through injected SQL input",
    ),
    (
        "Cross-Site Scripting",
        "an application input or page contains a script injection attempt "
        "that could execute in another user's browser",
    ),
    (
        "Suspicious Activity",
        "an event has a security-relevant anomaly but does not clearly fit "
        "another known attack category",
    ),
    (
        "Unknown / Ambiguous Activity",
        "the available message is incomplete, ambiguous, or lacks enough "
        "evidence to determine whether the event is benign or malicious",
    ),
)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as artifact:
        for block in iter(lambda: artifact.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


class SLMTriageService:
    """Lazy CPU-only ONNX zero-shot classifier backed by a pinned model."""

    def __init__(self, model_dir: Path | None = None):
        configured_dir = Path(settings.slm_model_dir) if settings.slm_model_dir else None
        self.model_dir = model_dir or configured_dir or MODEL_DIR
        self._lock = Lock()
        self._session = None
        self._tokenizer = None
        self._numpy = None
        self._ort = None
        self._entailment_index = None
        self._input_types = {}
        self._output_name = None
        self._verified = False
        self._initialization_ms = None
        self._last_status = "not_run"
        self._last_latency_ms = None

    def _load(self) -> None:
        if self._session is not None:
            return
        with self._lock:
            if self._session is not None:
                return
            started = perf_counter()
            import numpy as np
            import onnxruntime as ort
            from tokenizers import Tokenizer

            model_path = self.model_dir / "model_quantized.onnx"
            tokenizer_path = self.model_dir / "tokenizer.json"
            config_path = self.model_dir / "config.json"
            for path in (model_path, tokenizer_path, config_path):
                if not path.is_file():
                    raise FileNotFoundError(f"Required SLM artifact missing: {path.name}")
            if model_path.stat().st_size != MODEL_SIZE_BYTES:
                raise ValueError("SLM ONNX artifact size does not match the pinned model.")
            if _sha256(model_path) != MODEL_SHA256:
                raise ValueError("SLM ONNX artifact checksum validation failed.")
            if _sha256(tokenizer_path) != TOKENIZER_SHA256:
                raise ValueError("SLM tokenizer checksum validation failed.")

            with config_path.open("r", encoding="utf-8") as config_file:
                config = json.load(config_file)
            id_to_label = {
                int(index): str(label).strip().lower()
                for index, label in config.get("id2label", {}).items()
            }
            entailment_indices = [
                index
                for index, label in id_to_label.items()
                if label == "entailment"
            ]
            non_entailment_indices = [
                index
                for index, label in id_to_label.items()
                if label in {"not_entailment", "contradiction"}
            ]
            if len(entailment_indices) != 1 or len(non_entailment_indices) != 1:
                raise ValueError("SLM configuration has unsupported NLI label mapping.")

            tokenizer = Tokenizer.from_file(str(tokenizer_path))
            tokenizer.enable_truncation(
                max_length=settings.slm_max_sequence_length,
                strategy="longest_first",
            )
            tokenizer.enable_padding(
                pad_id=int(config.get("pad_token_id", 0)),
                pad_token="[PAD]",
            )

            options = ort.SessionOptions()
            options.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
            options.intra_op_num_threads = 1
            options.inter_op_num_threads = 1
            options.log_severity_level = 3
            session = ort.InferenceSession(
                str(model_path),
                sess_options=options,
                providers=["CPUExecutionProvider"],
            )
            inputs = session.get_inputs()
            input_types = {
                "tensor(int64)": np.int64,
                "tensor(int32)": np.int32,
            }
            supported_inputs = {"input_ids", "attention_mask", "token_type_ids"}
            if not {"input_ids", "attention_mask"}.issubset(
                {item.name for item in inputs}
            ):
                raise ValueError("SLM ONNX graph has unsupported input tensors.")
            if any(item.name not in supported_inputs for item in inputs):
                raise ValueError("SLM ONNX graph exposes an unsupported input tensor.")
            for item in inputs:
                if item.type not in input_types:
                    raise ValueError("SLM ONNX graph uses an unsupported input dtype.")

            self._numpy = np
            self._ort = ort
            self._tokenizer = tokenizer
            self._session = session
            self._input_types = {
                item.name: input_types[item.type] for item in inputs
            }
            self._output_name = session.get_outputs()[0].name
            self._entailment_index = entailment_indices[0]
            self._verified = True
            self._initialization_ms = (perf_counter() - started) * 1000

    def classify(self, text: str) -> TriageResult:
        started = perf_counter()
        try:
            self._load()
            np = self._numpy
            tokenizer = self._tokenizer
            premise = text[:10_000]
            encodings = tokenizer.encode_batch(
                [
                    (
                    premise,
                    f"This security alert describes {description}.",
                    )
                    for _, description in CATEGORIES
                ]
            )
            feature_lists = {
                "input_ids": [encoding.ids for encoding in encodings],
                "attention_mask": [
                    encoding.attention_mask for encoding in encodings
                ],
                "token_type_ids": [encoding.type_ids for encoding in encodings],
            }
            model_inputs = {
                name: np.asarray(feature_lists[name], dtype=dtype)
                for name, dtype in self._input_types.items()
            }

            run_options = self._ort.RunOptions()
            timer = Timer(
                settings.slm_timeout_seconds,
                self._request_stop,
                args=(run_options,),
            )
            timer.daemon = True
            timer.start()
            try:
                outputs = self._session.run(
                    [self._output_name],
                    model_inputs,
                    run_options=run_options,
                )
            finally:
                timer.cancel()
            if run_options.terminate:
                raise TimeoutError("SLM inference exceeded its configured deadline.")

            ranked = self._rank_logits(
                outputs[0],
                self._entailment_index,
                np,
            )
            elapsed_ms = (perf_counter() - started) * 1000
            self._last_status = "success"
            self._last_latency_ms = elapsed_ms
            return TriageResult(
                alert_type=ranked[0][0],
                priority="MEDIUM",
                score=ranked[0][1],
                reason=(
                    "CPU ONNX zero-shot NLI ranked this category highest. "
                    "The semantic score is not a calibrated probability."
                ),
                classifier="slm",
                model_id=MODEL_ID,
                model_revision=MODEL_REVISION,
                inference_mode="cpu_onnx",
                inference_status="success",
                latency_ms=elapsed_ms,
                candidates=[
                    TriageCandidate(category, score)
                    for category, score in ranked[:3]
                ],
            )
        except Exception as error:
            self._last_status = (
                "timeout" if isinstance(error, TimeoutError) else "error"
            )
            self._last_latency_ms = (perf_counter() - started) * 1000
            raise

    @staticmethod
    def _request_stop(run_options) -> None:
        run_options.terminate = True

    @staticmethod
    def _rank_logits(logits, entailment_index: int, numpy_module) -> list:
        logits = numpy_module.asarray(logits)
        if logits.shape != (len(CATEGORIES), 2):
            raise ValueError("SLM returned an unexpected logits tensor shape.")
        if not numpy_module.isfinite(logits).all():
            raise ValueError("SLM returned non-finite logits.")

        entailment_logits = [
            float(row[entailment_index])
            for row in logits
        ]
        max_logit = max(entailment_logits)
        weights = [math.exp(value - max_logit) for value in entailment_logits]
        denominator = sum(weights)
        if not math.isfinite(denominator) or denominator <= 0:
            raise ValueError("SLM returned invalid category scores.")
        return sorted(
            (
                (category, weight / denominator)
                for (category, _), weight in zip(CATEGORIES, weights)
            ),
            key=lambda item: item[1],
            reverse=True,
        )

    def status(self, enabled: bool) -> dict:
        model_path = self.model_dir / "model_quantized.onnx"
        tokenizer_path = self.model_dir / "tokenizer.json"
        return {
            "enabled": enabled,
            "model_id": MODEL_ID,
            "model_revision": MODEL_REVISION,
            "license": MODEL_LICENSE,
            "inference_mode": "cpu_onnx",
            "artifact_present": model_path.is_file() and tokenizer_path.is_file(),
            "artifact_size_bytes": (
                model_path.stat().st_size if model_path.is_file() else None
            ),
            "artifact_checksum_verified": self._verified,
            "loaded": self._session is not None,
            "initialization_latency_ms": self._initialization_ms,
            "last_inference_status": self._last_status,
            "last_inference_latency_ms": self._last_latency_ms,
            "categories": [category for category, _ in CATEGORIES],
            "routing": {
                "benign_score_threshold": settings.slm_benign_score_threshold,
                "benign_margin_threshold": settings.slm_benign_margin_threshold,
                "uncertainty_score_threshold": (
                    settings.slm_uncertainty_score_threshold
                ),
                "uncertainty_margin_threshold": (
                    settings.slm_uncertainty_margin_threshold
                ),
            },
        }
