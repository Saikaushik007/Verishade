# Image forensics

VeriShade runs bounded, local image checks during `POST /api/v1/scan` for supported images:

- Pillow verifies that the bytes decode as JPEG, PNG, WebP, or GIF and enforces a 20 megapixel analysis limit.
- EXIF fields are extracted as observations. Missing metadata and editor tags carry no score penalty.
- JPEGs receive an Error Level Analysis (ELA) difference map and relative tile comparison. ELA is not a manipulation detector; ordinary texture, resaves, and export settings can produce differences. Other formats report ELA as unavailable.
- A 64-bit perceptual hash and exact SHA-256 comparison are checked against at most the 300 most recent stored image cases. This is not a public web search.
- Evidence correlation separates observed facts, possible concerns, and unknown checks. The heuristic score is an evidence indicator, not a probability; the optional AI model does not affect it.
- Original files are not retained by the current service. A scaled JPEG preview and ELA map are stored with the investigation record so history can reopen the visual evidence. History list responses omit these images; the detail endpoint returns them.

## Optional AI-image model

The adapter supports a local Hugging Face `image-classification` model with `artificial` and `human` labels. It is disabled by default. One candidate investigated for this integration is [`Tamarillo/ai-image-forensics-guard-tiny`](https://huggingface.co/Tamarillo/ai-image-forensics-guard-tiny), which the model card lists as Apache-2.0 and describes as a 22.1M parameter DINOv2-small model. Its reported FP32 ONNX artifact is 88.5 MB. The model card reports a 30.53% mean equal-error rate across its five public suites and a 31.0% real-photo false-positive rate in its social-media recompression stress suite at the stated operating point. These are publisher-reported benchmarks, not an independent VeriShade evaluation. The card also documents substantially different performance by dataset and operating point. NIST similarly highlights generalization, post-processing, interpretability, and evaluation coverage as key concerns for synthetic-image detectors.

To opt in, from the repository root:

```powershell
$env:VERISHADE_AI_MODEL_ID = 'Tamarillo/ai-image-forensics-guard-tiny'
$env:INSTALL_AI_MODEL = 'true'
docker compose up --build
```

The first image scan downloads model files from Hugging Face to the local model cache. Inference runs locally; image bytes are not sent to a hosted inference provider. Keep the variable unset to leave the capability unavailable. Returned model scores are labeled uncalibrated and excluded from VeriShade's evidence score. Review the model card, benchmark datasets, license, and intended use before deployment.

References: [model card, weights, Apache-2.0 declaration, inference setup, and benchmark tables](https://huggingface.co/Tamarillo/ai-image-forensics-guard-tiny); [NIST Synthetic Content report, synthetic image detection and evaluation issues](https://airc.nist.gov/docs/NIST.AI.100-4.SyntheticContent.ipd.pdf).
