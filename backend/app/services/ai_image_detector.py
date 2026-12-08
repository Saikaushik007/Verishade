"""Opt-in local classifier adapter. Its output is an indicator, not a verdict."""

from io import BytesIO
from threading import Lock

from PIL import Image

from app.core.config import get_settings

_loaded_model_id: str | None = None
_pipeline = None
_pipeline_error: str | None = None
_pipeline_lock = Lock()


def detect_ai_image_from_image(rgb_image: Image.Image) -> dict:
    """Run optional local AI-image classification directly on an already-decoded RGB Pillow image."""
    model_id = get_settings().VERISHADE_AI_MODEL_ID.strip()
    if not model_id:
        return {
            "available": False,
            "status": "unavailable",
            "model": None,
            "reason": "No local AI-image model is configured. No AI-generation score was produced.",
        }

    global _loaded_model_id, _pipeline, _pipeline_error
    with _pipeline_lock:
        if _loaded_model_id != model_id:
            _loaded_model_id = model_id
            _pipeline = None
            _pipeline_error = None
        if _pipeline is None and _pipeline_error is None:
            try:
                from transformers import pipeline
                _pipeline = pipeline("image-classification", model=model_id, device=-1, trust_remote_code=False)
            except Exception as exc:
                _pipeline_error = f"Optional model could not be loaded ({type(exc).__name__})."
        if _pipeline is None:
            return {
                "available": False,
                "status": "unavailable",
                "model": model_id,
                "reason": _pipeline_error or "Optional model is unavailable.",
            }

        try:
            rgb = rgb_image if rgb_image.mode == "RGB" else rgb_image.convert("RGB")
            try:
                candidates = _pipeline(rgb, top_k=2)
            finally:
                if rgb is not rgb_image:
                    rgb.close()
        except Exception as exc:
            return {
                "available": False,
                "status": "unavailable",
                "model": model_id,
                "reason": f"Optional model inference failed ({type(exc).__name__}).",
            }

    artificial = next((item for item in candidates if "artificial" in item["label"].lower()), None)
    human = next((item for item in candidates if "human" in item["label"].lower()), None)
    top = max((item for item in (artificial, human) if item), key=lambda item: item["score"], default=None)
    return {
        "available": bool(top),
        "status": "indicator" if top else "unavailable",
        "model": model_id,
        "label": top["label"] if top else None,
        "detector_score": round(float(top["score"]), 4) if top else None,
        "score_kind": "uncalibrated model output; not a probability",
        "reason": "A local model indicator was generated; it does not establish authenticity or manipulation." if top else "Model output did not contain the expected artificial/human labels.",
    }


def detect_ai_image(content: bytes) -> dict:
    """Backward-compatible byte-based optional AI-image classifier entrypoint."""
    if not get_settings().VERISHADE_AI_MODEL_ID.strip():
        return {
            "available": False,
            "status": "unavailable",
            "model": None,
            "reason": "No local AI-image model is configured. No AI-generation score was produced.",
        }
    with Image.open(BytesIO(content)) as image:
        return detect_ai_image_from_image(image)
