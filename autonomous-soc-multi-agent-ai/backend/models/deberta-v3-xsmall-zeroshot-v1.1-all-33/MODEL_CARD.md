# SLM model provenance

- Model: `MoritzLaurer/deberta-v3-xsmall-zeroshot-v1.1-all-33`
- Upstream revision: `262ae02f29173eec1c250f90804dc7edc677dcff`
- License: MIT
- Upstream model card: https://huggingface.co/MoritzLaurer/deberta-v3-xsmall-zeroshot-v1.1-all-33
- Quantized ONNX artifact: `onnx/model_quantized.onnx`
- ONNX SHA-256: `1fbf78872ceab4e8003eaa0696896008c019d5a239be734c5d6230f312ad480e`
- ONNX size: 87,246,195 bytes
- Tokenizer: upstream `tokenizer.json` at the same revision
- Tokenizer SHA-256: `05402ffae6dd382a8491b1d29bfc139bec5d332662e86a026f433ce54c25c202`

The model was fine-tuned for natural-language-inference zero-shot classification.
Its upstream configuration maps `entailment` to output index 0 and
`not_entailment` to output index 1. The application uses the entailment logits
for one alert/category hypothesis per row and applies a softmax across the
candidate categories. These scores are ranking signals, not calibrated
probabilities. The model is loaded with ONNX Runtime's CPU execution provider;
the application does not install or invoke PyTorch.
