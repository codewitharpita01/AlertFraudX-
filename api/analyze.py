"""Vercel Python Serverless Function endpoint for AlertFraudX inference."""

from __future__ import annotations

import json
import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import parse_qs, urlparse

# Ensure project root is importable inside Vercel serverless runtime
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src.config import CATEGORIES, CATEGORY_DISPLAY_NAMES, MODEL_COMPARISON_PATH  # noqa: E402
from src.database.pii_masker import mask_sensitive_data  # noqa: E402
from src.models.predictor import FraudPredictor, MessageAnalysisResult, URLAnalysisResult  # noqa: E402

_PREDICTOR: Optional[FraudPredictor] = None


def get_predictor() -> FraudPredictor:
    """Return a cached FraudPredictor instance across warm serverless invocations."""
    global _PREDICTOR
    if _PREDICTOR is None:
        _PREDICTOR = FraudPredictor()
    return _PREDICTOR


def _serialize_sign(sign: Any) -> Dict[str, Any]:
    return {
        "code": sign.code,
        "label": sign.label,
        "severity": sign.severity,
        "matched_text": sign.matched_text,
        "explanation": sign.explanation,
        "category_hint": sign.category_hint,
    }


def _serialize_url_result(res: URLAnalysisResult) -> Dict[str, Any]:
    return {
        "input_type": res.input_type,
        "raw_input": res.raw_input,
        "masked_input": mask_sensitive_data(res.raw_input),
        "normalized_url": res.normalized_url,
        "risk_score": res.risk_score,
        "risk_level": res.risk_level,
        "confidence": res.confidence,
        "category": res.category,
        "category_display": res.category_display,
        "ml_phishing_probability": res.ml_phishing_probability,
        "lexical_features": res.lexical_features,
        "impersonated_domain": res.impersonated_domain,
        "warning_signs": [_serialize_sign(s) for s in res.warning_signs],
        "recommendations": res.recommendations,
        "disclaimer": res.disclaimer,
        "summary_statement": res.summary_statement,
    }


def _serialize_message_result(res: MessageAnalysisResult) -> Dict[str, Any]:
    return {
        "input_type": res.input_type,
        "raw_input": res.raw_input,
        "masked_input": mask_sensitive_data(res.raw_input),
        "cleaned_text": res.cleaned_text,
        "risk_score": res.risk_score,
        "risk_level": res.risk_level,
        "confidence": res.confidence,
        "category": res.category,
        "category_display": res.category_display,
        "class_probabilities": res.class_probabilities,
        "top_contributing_terms": [
            {"term": term, "contribution": round(float(score), 4)}
            for term, score in res.top_contributing_terms
        ],
        "highlighted_html": res.highlighted_html,
        "warning_signs": [_serialize_sign(s) for s in res.warning_signs],
        "extracted_urls": [_serialize_url_result(u) for u in res.extracted_urls],
        "recommendations": res.recommendations,
        "disclaimer": res.disclaimer,
        "summary_statement": res.summary_statement,
    }


class handler(BaseHTTPRequestHandler):
    """Vercel serverless HTTP entrypoint for /api/analyze."""

    def _send_json(self, status_code: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        query = parse_qs(urlparse(self.path).query)
        payload: Dict[str, Any] = {
            "status": "ok",
            "service": "AlertFraudX",
            "mode": "serverless",
            "endpoints": {"analyze": "POST /api/analyze"},
        }
        if query.get("meta") == ["1"]:
            payload["categories"] = [
                {"id": c, "name": CATEGORY_DISPLAY_NAMES.get(c, c)} for c in CATEGORIES
            ]
            if MODEL_COMPARISON_PATH.exists():
                try:
                    payload["benchmarks"] = json.loads(
                        MODEL_COMPARISON_PATH.read_text(encoding="utf-8")
                    )
                except Exception:
                    payload["benchmarks"] = None
        self._send_json(200, payload)

    def do_POST(self) -> None:
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": "Invalid Content-Length header."})
            return

        if content_length <= 0 or content_length > 100_000:
            self._send_json(400, {"error": "Request body must be between 1 and 100,000 bytes."})
            return

        try:
            raw_body = self.rfile.read(content_length).decode("utf-8")
            data = json.loads(raw_body)
        except Exception:
            self._send_json(400, {"error": "Invalid JSON payload."})
            return

        if not isinstance(data, dict):
            self._send_json(400, {"error": "JSON body must be an object."})
            return

        mode = str(data.get("mode", "message")).strip().lower()
        text = data.get("text", "")

        try:
            predictor = get_predictor()
            if mode == "url":
                result = predictor.analyze_url(text)
                self._send_json(200, _serialize_url_result(result))
            elif mode == "message":
                result = predictor.analyze_message(text)
                self._send_json(200, _serialize_message_result(result))
            else:
                self._send_json(400, {"error": "Unsupported mode. Use 'message' or 'url'."})
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
        except Exception:
            self._send_json(500, {"error": "Analysis failed due to an internal inference error."})
