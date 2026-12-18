"""Read-only ML artifact loader and feature extraction with strict rules-only fallback."""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from socmind_service.config import get_settings

logger = logging.getLogger("socmind.ml")

FEATURE_VERSION = "v1"
FEATURE_NAMES = [
    "failure_count",
    "success_count",
    "distinct_failed_accounts",
    "max_account_failures",
    "window_span_seconds",
    "shortest_failure_gap_seconds",
    "missing_shortest_gap",
    "success_delay_seconds",
    "missing_success_delay",
    "failure_concentration_ratio",
    "success_ratio",
    "asset_critical",
    "success_after_r1",
]


@dataclass(frozen=True)
class MLInferenceResult:
    model_version: str | None
    model_score: float | None
    status: str  # "rules_only" | "applied" | "fallback"
    reason: str | None = None


def extract_feature_vector(facts: dict[str, Any]) -> np.ndarray:
    """Extract ordered feature vector from window facts (no IDs, IPs, labels, or rule scores)."""
    values = [float(facts.get(name, 0.0)) for name in FEATURE_NAMES]
    return np.asarray([values], dtype=np.float64)


class ModelRuntime:
    """Loads a reviewed scikit-learn model bundle verified by SHA-256."""

    def __init__(self) -> None:
        self._cached_path: str = ""
        self._cached_sha: str = ""
        self._bundle: dict[str, Any] | None = None
        self._load_error: str | None = None

    def _reset_cache(self) -> None:
        self._cached_path = ""
        self._cached_sha = ""
        self._bundle = None
        self._load_error = None

    def status(self) -> dict[str, Any]:
        settings = get_settings()
        path_str = settings.model_artifact_path.strip()
        if not path_str:
            return {
                "mode": "rules_only",
                "configured": False,
                "available": False,
                "model_version": None,
                "feature_version": FEATURE_VERSION,
                "reason": "ML adjustment disabled (rules-only mode).",
            }
        bundle, err = self._ensure_loaded(path_str, settings.model_expected_sha256.strip().lower())
        if bundle is None:
            return {
                "mode": "fallback",
                "configured": True,
                "available": False,
                "model_version": None,
                "feature_version": FEATURE_VERSION,
                "reason": err or "Model unavailable; rules-only fallback active.",
            }
        return {
            "mode": "hybrid",
            "configured": True,
            "available": True,
            "model_version": bundle["model_version"],
            "feature_version": bundle["feature_version"],
            "artifact_sha256": self._cached_sha,
            "reason": None,
        }

    def _ensure_loaded(self, path_str: str, expected_sha: str) -> tuple[dict[str, Any] | None, str | None]:
        if (
            self._bundle is not None
            and self._cached_path == path_str
            and (not expected_sha or self._cached_sha == expected_sha)
        ):
            return self._bundle, None

        p = Path(path_str)
        if not p.is_file():
            self._reset_cache()
            return None, "Model artifact file is missing."

        try:
            digest = hashlib.sha256(p.read_bytes()).hexdigest().lower()
            if expected_sha and digest != expected_sha:
                self._reset_cache()
                return None, "Model artifact digest verification failed."

            bundle = joblib.load(p)
            if not isinstance(bundle, dict) or "estimator" not in bundle:
                self._reset_cache()
                return None, "Invalid model artifact structure."

            if bundle.get("feature_version") != FEATURE_VERSION:
                self._reset_cache()
                return None, "Model feature version mismatch."

            if list(bundle.get("feature_names", [])) != FEATURE_NAMES:
                self._reset_cache()
                return None, "Model feature schema mismatch."

            self._cached_path = path_str
            self._cached_sha = digest
            self._bundle = bundle
            self._load_error = None
            return bundle, None
        except Exception as exc:  # noqa: BLE001
            logger.warning("Model load failed cleanly: %s", type(exc).__name__)
            self._reset_cache()
            return None, "Model artifact load error."

    def score(self, facts: dict[str, Any]) -> MLInferenceResult:
        settings = get_settings()
        path_str = settings.model_artifact_path.strip()
        if not path_str:
            return MLInferenceResult(model_version=None, model_score=None, status="rules_only")

        bundle, err = self._ensure_loaded(path_str, settings.model_expected_sha256.strip().lower())
        if bundle is None:
            return MLInferenceResult(
                model_version=None,
                model_score=None,
                status="fallback",
                reason=err,
            )

        try:
            X = extract_feature_vector(facts)
            estimator = bundle["estimator"]
            proba = float(estimator.predict_proba(X)[0, 1])
            proba = max(0.0, min(1.0, proba))
            return MLInferenceResult(
                model_version=str(bundle["model_version"]),
                model_score=round(proba, 6),
                status="applied",
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("Model inference fallback triggered: %s", type(exc).__name__)
            return MLInferenceResult(
                model_version=None,
                model_score=None,
                status="fallback",
                reason="Inference execution error; kept rule score.",
            )


model_runtime = ModelRuntime()
