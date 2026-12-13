"""Pinned sentence encoder shared by offline ingestion and analyst queries."""
from hashlib import sha256
from pathlib import Path
from threading import Lock

REVISION = "1110a243fdf4706b3f48f1d95db1a4f5529b4d41"
MODEL = "sentence-transformers/all-MiniLM-L6-v2"
DIRECTORY = Path(__file__).resolve().parents[2] / "models" / "minilm"
FILES = {
    "model_quint8_avx2.onnx": "b941bf19f1f1283680f449fa6a7336bb5600bdcd5f84d10ddc5cd72218a0fd21",
    "tokenizer.json": "be50c3628f2bf5bb5e3a7f17b1f74611b2561a3a27eeab05e5aa30f411572037",
}


class Encoder:
    def __init__(self, directory=DIRECTORY):
        self.directory = directory
        self.lock = Lock()
        self.session = None

    def load(self):
        with self.lock:
            if self.session is not None:
                return
            import onnxruntime as ort
            from tokenizers import Tokenizer
            for name, digest in FILES.items():
                if sha256((self.directory / name).read_bytes()).hexdigest() != digest:
                    raise ValueError("Embedding artifact integrity check failed")
            self.tokenizer = Tokenizer.from_file(str(self.directory / "tokenizer.json"))
            self.tokenizer.enable_truncation(max_length=256)
            options = ort.SessionOptions()
            options.intra_op_num_threads = options.inter_op_num_threads = 1
            self.session = ort.InferenceSession(str(self.directory / "model_quint8_avx2.onnx"),
                sess_options=options, providers=["CPUExecutionProvider"])

    def encode(self, text):
        if not text.strip() or len(text) > 4096:
            raise ValueError("Expected 1 to 4096 characters")
        self.load()
        import numpy as np
        tokens = self.tokenizer.encode(text)
        values = dict(input_ids=tokens.ids, attention_mask=tokens.attention_mask, token_type_ids=tokens.type_ids)
        feeds = {item.name: np.asarray([values[item.name]], dtype=np.int64) for item in self.session.get_inputs()}
        hidden = self.session.run(None, feeds)[0][0]
        vector = np.average(hidden, axis=0, weights=tokens.attention_mask).astype(np.float32)
        norm = np.linalg.norm(vector)
        if vector.shape != (384,) or not np.isfinite(norm) or norm <= 0:
            raise ValueError("Invalid embedding")
        return (vector / norm).tolist()


encoder = Encoder()
