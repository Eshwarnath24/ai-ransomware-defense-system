"""
src/stage_5_anomaly/anomaly_scorer.py
=======================================
Stage 5 — Real-Time Anomaly Scoring Engine (DAC-OCF Runtime)

This is the RUNTIME component consumed by Stage 6 (Threat Fusion).
It accepts per-event Stage 4 feature vectors (7 dimensions) and produces
calibrated anomaly scores with risk tier classifications.

Two operating modes:
    1. ML Mode (primary):
       - Uses pre-trained Isolation Forest (DAC) + One-Class SVM (OCF)
       - Evaluates against the 7 Stage 4 behavioral telemetry features
       - Produces fused DAC-OCF anomaly score: S_anomaly = w_IF * S_IF + w_SVM * S_SVM
       - Requires models to be trained via train_stage5.py

    2. Heuristic Fallback Mode:
       - Uses weighted combination of Stage 4 signals directly
       - Used if model files are missing or unreadable

Risk Tier Assignment:
    SAFE     : S_anomaly < 0.25
    WATCH    : 0.25 <= S_anomaly < 0.50
    SUSPECT  : 0.50 <= S_anomaly < 0.75
    CRITICAL : S_anomaly >= 0.75
"""

import logging
import math
import os
import threading
from typing import Any, Dict, List, Optional

import joblib
import numpy as np

logger = logging.getLogger(__name__)

# The 7 Stage 4 feature columns used for ML scoring
FEATURE_COLUMNS: List[str] = [
    "S_entropy",
    "S_ETD",
    "S_dist",
    "S_dev",
    "S_stab",
    "lambda_norm",
    "branching_n",
]

# Heuristic weights for fallback mode
HEURISTIC_WEIGHTS: Dict[str, float] = {
    "S_entropy": 0.30,
    "S_ETD": 0.20,
    "S_dist": 0.15,
    "S_dev": 0.15,
    "S_stab_inv": 0.10,
    "lambda_norm": 0.10,
}

# Default baseline feature values for unobserved or partial fields
DEFAULT_FEATURE_VALUES: Dict[str, float] = {
    "S_entropy": 0.50,
    "S_ETD": 0.50,
    "S_dist": 0.05,
    "S_dev": 0.05,
    "S_stab": 0.80,
    "lambda_norm": 0.05,
    "branching_n": 0.625,
}

# Default risk tier thresholds
DEFAULT_THRESHOLDS: Dict[str, float] = {
    "SAFE": 0.25,
    "WATCH": 0.50,
    "SUSPECT": 0.75,
}


def _safe_float(val: Any, default: float = 0.0) -> float:
    """Safely convert any input value to a finite float."""
    if val is None:
        return default
    try:
        f = float(val)
        return default if np.isnan(f) or np.isinf(f) else f
    except (ValueError, TypeError):
        return default


_MODEL_ARTIFACT_CACHE: Dict[str, tuple] = {}
_CACHE_LOCK = threading.Lock()


def _compile_fast_bundle(if_model: Any, svm_model: Any, scaler: Any) -> Optional[dict]:
    """
    Extract flat Python tuples from fitted sklearn IsolationForest,
    OneClassSVM (RBF), and MinMaxScaler so single-event inference bypasses
    joblib.Parallel(require='sharedmem') and sklearn validation overhead
    (>100x faster, numerically equivalent to sklearn decision_function).
    """
    try:
        from sklearn.ensemble._iforest import _average_path_length

        if (
            not hasattr(if_model, "estimators_")
            or not hasattr(if_model, "estimators_features_")
            or not hasattr(if_model, "_decision_path_lengths")
            or not hasattr(if_model, "_average_path_length_per_tree")
        ):
            return None

        trees = []
        subsample = bool(getattr(if_model, "_max_features", None) != getattr(if_model, "n_features_in_", None))
        for est, feat_idx, dpl, apl in zip(
            if_model.estimators_,
            if_model.estimators_features_,
            if_model._decision_path_lengths,
            if_model._average_path_length_per_tree,
        ):
            t = est.tree_
            left = tuple(int(v) for v in t.children_left)
            right = tuple(int(v) for v in t.children_right)
            raw_feat = t.feature
            if subsample:
                fmap = tuple(int(feat_idx[f]) if f >= 0 else -1 for f in raw_feat)
            else:
                fmap = tuple(int(f) for f in raw_feat)
            thr = tuple(float(v) for v in t.threshold)
            # Matches sklearn._iforest._parallel_compute_tree_depths exactly
            leaf_depth = tuple(float(d + a - 1.0) for d, a in zip(dpl, apl))
            trees.append((left, right, fmap, thr, leaf_depth))

        avg_max = float(_average_path_length([if_model._max_samples])[0])
        denom = float(len(trees) * avg_max)
        if_offset = float(if_model.offset_)

        svm_fast = None
        if getattr(svm_model, "kernel", None) == "rbf" and hasattr(svm_model, "support_vectors_"):
            svs = tuple(tuple(float(v) for v in row) for row in svm_model.support_vectors_)
            alphas = tuple(float(v) for v in svm_model.dual_coef_[0])
            gamma = float(svm_model._gamma)
            intercept = float(svm_model.intercept_[0])
            svm_fast = (svs, alphas, gamma, intercept)

        scaler_fast = None
        if scaler is not None and hasattr(scaler, "scale_") and hasattr(scaler, "min_"):
            scaler_fast = (
                tuple(float(v) for v in scaler.scale_),
                tuple(float(v) for v in scaler.min_),
            )
        elif scaler is not None:
            return None

        return {
            "n_features": int(getattr(if_model, "n_features_in_", 7)),
            "trees": tuple(trees),
            "denom": denom,
            "if_offset": if_offset,
            "svm": svm_fast,
            "scaler": scaler_fast,
        }
    except Exception as exc:
        logger.debug("[Stage5-Scorer] Fast inference compile skipped: %s", exc)
        return None


def _load_cached_artifacts(model_dir: str) -> tuple:
    if_path = os.path.join(model_dir, "isolation_forest.joblib")
    svm_path = os.path.join(model_dir, "one_class_svm.joblib")
    scaler_path = os.path.join(model_dir, "scaler.joblib")
    meta_path = os.path.join(model_dir, "training_metadata.json")
    sig = (
        os.path.getmtime(if_path),
        os.path.getmtime(svm_path),
        os.path.getmtime(scaler_path) if os.path.isfile(scaler_path) else 0.0,
        os.path.getmtime(meta_path) if os.path.isfile(meta_path) else 0.0,
    )
    abs_dir = os.path.abspath(model_dir)
    with _CACHE_LOCK:
        cached = _MODEL_ARTIFACT_CACHE.get(abs_dir)
        if cached is not None and cached[0] == sig:
            return cached[1]
        if_model = joblib.load(if_path)
        if hasattr(if_model, "n_jobs"):
            if_model.n_jobs = 1
        svm_model = joblib.load(svm_path)
        scaler = joblib.load(scaler_path) if os.path.isfile(scaler_path) else None
        cal = None
        if os.path.isfile(meta_path):
            import json
            with open(meta_path, "r", encoding="utf-8") as mf:
                cal = (json.load(mf) or {}).get("calibration")
        fast_bundle = _compile_fast_bundle(if_model, svm_model, scaler)
        bundle = (if_model, svm_model, scaler, cal, fast_bundle)
        _MODEL_ARTIFACT_CACHE[abs_dir] = (sig, bundle)
        return bundle


class AnomalyScorer:
    """
    Real-time anomaly scoring engine for Stage 4 feature vectors.

    Parameters
    ----------
    model_dir : str, optional
        Directory containing pre-trained model files.
    w_if : float
        Weight for Isolation Forest score in fusion (default 0.6).
    w_svm : float
        Weight for One-Class SVM score in fusion (default 0.4).
    thresholds : dict, optional
        Risk tier thresholds.
    """

    def __init__(
        self,
        model_dir: str = "models",
        w_if: Optional[float] = None,
        w_svm: Optional[float] = None,
        thresholds: Optional[Dict[str, float]] = None,
    ) -> None:
        if w_if is None or w_svm is None:
            try:
                import yaml
                cfg_path = os.path.join(
                    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                    "config.yaml",
                )
                if os.path.isfile(cfg_path):
                    with open(cfg_path, "r", encoding="utf-8") as cf:
                        cfg = yaml.safe_load(cf) or {}
                    fw = (cfg.get("stage_5") or {}).get("fusion_weights") or {}
                    if w_if is None:
                        w_if = float(fw.get("isolation_forest", 0.6))
                    if w_svm is None:
                        w_svm = float(fw.get("one_class_svm", 0.4))
            except Exception:
                pass
        w_if = 0.6 if w_if is None else float(w_if)
        w_svm = 0.4 if w_svm is None else float(w_svm)
        self.model_dir = model_dir
        self.w_if = w_if
        self.w_svm = w_svm
        self.thresholds = thresholds or DEFAULT_THRESHOLDS.copy()

        # Models & Scaler
        self._isolation_forest = None
        self._one_class_svm = None
        self._scaler = None
        self._calibration = None
        self._fast_bundle = None
        self._ml_mode: bool = False
        self._lock = threading.RLock()

        # Statistics
        self.total_scored: int = 0
        self.total_anomalies: int = 0

        # Attempt to load models
        self._try_load_models()

    def _try_load_models(self) -> None:
        """Attempt to load pre-trained models from the model directory."""
        if_path = os.path.join(self.model_dir, "isolation_forest.joblib")
        svm_path = os.path.join(self.model_dir, "one_class_svm.joblib")

        if os.path.isfile(if_path) and os.path.isfile(svm_path):
            try:
                (
                    self._isolation_forest,
                    self._one_class_svm,
                    self._scaler,
                    self._calibration,
                    self._fast_bundle,
                ) = _load_cached_artifacts(self.model_dir)
                self._ml_mode = True
                logger.info(
                    "[Stage5-Scorer] ML mode active. Loaded models from: %s",
                    self.model_dir,
                )
            except Exception as exc:
                logger.warning(
                    "[Stage5-Scorer] Failed to load models, using heuristic fallback: %s",
                    exc,
                )
                self._ml_mode = False
        else:
            logger.info(
                "[Stage5-Scorer] No trained models found in '%s'. Using heuristic fallback.",
                self.model_dir,
            )
            self._ml_mode = False

    @property
    def is_ml_mode(self) -> bool:
        """Return True if ML models are loaded and active."""
        return self._ml_mode

    def score(self, feature_vector: Dict[str, Any]) -> Dict[str, Any]:
        """
        Score a single Stage 4 feature vector.
        """
        with self._lock:
            if self._ml_mode and self._isolation_forest is not None and self._one_class_svm is not None:
                try:
                    result = self._score_ml(feature_vector)
                except Exception as exc:
                    logger.debug("[Stage5-Scorer] ML scoring exception, fallback to heuristic: %s", exc)
                    result = self._score_heuristic(feature_vector)
            else:
                result = self._score_heuristic(feature_vector)

            # Assign risk tier
            result["risk_tier"] = self._assign_risk_tier(result["anomaly_score"])
            result["is_anomaly"] = result["anomaly_score"] >= self.thresholds["WATCH"]

            # Passthrough event context
            result["pid"] = feature_vector.get("pid", -1)
            result["file_path"] = feature_vector.get("file_path", "")
            result["timestamp"] = feature_vector.get("timestamp", 0)

            # Update statistics
            self.total_scored += 1
            if result["is_anomaly"]:
                self.total_anomalies += 1

            return result

    def score_feature_dict(self, feature_vector: Dict[str, Any]) -> Dict[str, Any]:
        """Alias for score()."""
        return self.score(feature_vector)

    def score_batch(self, feature_vectors: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Score a batch of Stage 4 feature vectors."""
        return [self.score(fv) for fv in feature_vectors]

    def _score_ml(self, feature_vector: Dict[str, Any]) -> Dict[str, Any]:
        """
        Score using the trained ML models (Isolation Forest + One-Class SVM).
        Uses the pre-compiled flat tree/RBF fast path when available (>100x
        faster than sklearn joblib.Parallel single-sample dispatch).
        """
        fb = self._fast_bundle
        if fb is not None and fb.get("svm") is not None:
            raw_vals = [
                _safe_float(
                    feature_vector.get(col),
                    DEFAULT_FEATURE_VALUES.get(col, 0.0),
                )
                for col in FEATURE_COLUMNS
            ]
            if len(raw_vals) != fb["n_features"]:
                return self._score_heuristic(feature_vector)

            scaler_fast = fb["scaler"]
            if scaler_fast is not None:
                sc_scale, sc_min = scaler_fast
                x = [v * s + m for v, s, m in zip(raw_vals, sc_scale, sc_min)]
            else:
                x = raw_vals

            # IsolationForest score_samples(x) - offset_
            depth_sum = 0.0
            for left, right, fmap, thr, leaf_depth in fb["trees"]:
                node = 0
                ln = left[0]
                while ln != -1:
                    node = ln if x[fmap[node]] <= thr[node] else right[node]
                    ln = left[node]
                depth_sum += leaf_depth[node]
            denom = fb["denom"]
            if_score_sample = -(2.0 ** (-(depth_sum / denom))) if denom != 0.0 else -0.5
            if_raw = -(if_score_sample - fb["if_offset"])

            # OneClassSVM RBF decision_function(x)
            svs, alphas, gamma, intercept = fb["svm"]
            acc = intercept
            neg_gamma = -gamma
            for sv, alpha in zip(svs, alphas):
                dist_sq = 0.0
                for xi, svi in zip(x, sv):
                    d = xi - svi
                    dist_sq += d * d
                acc += alpha * math.exp(neg_gamma * dist_sq)
            svm_raw = -acc
        else:
            # Fallback to sklearn estimators directly (e.g., custom/mocked models)
            X = self._feature_vector_to_array(feature_vector)
            n_expected = getattr(self._isolation_forest, "n_features_in_", None)
            if n_expected is not None and X.shape[1] != n_expected:
                return self._score_heuristic(feature_vector)
            X_proc = self._scaler.transform(X) if self._scaler is not None else X
            if_raw = -float(self._isolation_forest.decision_function(X_proc)[0])
            svm_raw = -float(self._one_class_svm.decision_function(X_proc)[0])

        # Normalize to [0, 1] using benign-calibrated curves from metadata when present
        cal = getattr(self, "_calibration", None) or {}
        if_offset = float(cal.get("if_offset", 0.0))
        if_scale = float(cal.get("if_scale", 10.0))
        svm_offset = float(cal.get("svm_offset", 0.0))
        svm_scale = float(cal.get("svm_scale", 3.0))

        if_score = self._sigmoid_normalize(if_raw - if_offset, scale=if_scale)
        svm_score = self._sigmoid_normalize(svm_raw - svm_offset, scale=svm_scale)

        # Superheated or extreme Hawkes burst boost
        if feature_vector.get("is_superheated", False) or feature_vector.get("branching_n", 0.0) >= 1.0:
            if_score = min(1.0, if_score + 0.20)
            svm_score = min(1.0, svm_score + 0.20)

        # Fused DAC-OCF score
        anomaly_score = self.w_if * if_score + self.w_svm * svm_score
        confidence = 2.0 * abs(anomaly_score - 0.5)

        return {
            "anomaly_score": float(min(1.0, max(0.0, anomaly_score))),
            "isolation_score": float(min(1.0, max(0.0, if_score))),
            "svm_score": float(min(1.0, max(0.0, svm_score))),
            "confidence": float(min(1.0, max(0.0, confidence))),
            "scoring_mode": "ml",
            "dimension_matched": True,
        }

    def _score_heuristic(self, feature_vector: Dict[str, Any]) -> Dict[str, Any]:
        """Heuristic fallback calculation."""
        s_entropy = _safe_float(feature_vector.get("S_entropy"), 0.0)
        s_etd = _safe_float(feature_vector.get("S_ETD"), 0.0)
        s_dist = _safe_float(feature_vector.get("S_dist"), 0.0)
        s_dev = _safe_float(feature_vector.get("S_dev"), 0.0)
        s_stab = _safe_float(feature_vector.get("S_stab"), 0.5)
        lambda_norm = _safe_float(feature_vector.get("lambda_norm"), 0.0)
        branching_n = _safe_float(feature_vector.get("branching_n"), 0.0)

        anomaly_score = (
            HEURISTIC_WEIGHTS["S_entropy"] * s_entropy
            + HEURISTIC_WEIGHTS["S_ETD"] * s_etd
            + HEURISTIC_WEIGHTS["S_dist"] * s_dist
            + HEURISTIC_WEIGHTS["S_dev"] * s_dev
            + HEURISTIC_WEIGHTS["S_stab_inv"] * (1.0 - s_stab)
            + HEURISTIC_WEIGHTS["lambda_norm"] * lambda_norm
        )

        if feature_vector.get("is_superheated", False) or branching_n >= 1.0:
            anomaly_score = min(1.0, anomaly_score + 0.20)

        anomaly_score = max(0.0, min(1.0, anomaly_score))
        confidence = 0.5 * (2.0 * abs(anomaly_score - 0.5))

        return {
            "anomaly_score": float(anomaly_score),
            "isolation_score": None,
            "svm_score": None,
            "confidence": float(np.clip(confidence, 0.0, 1.0)),
            "scoring_mode": "heuristic",
            "dimension_matched": False,
        }

    def _feature_vector_to_array(self, feature_vector: Dict[str, Any]) -> np.ndarray:
        """Convert a Stage 4 feature dict to a numpy array for model input."""
        values = [
            _safe_float(
                feature_vector.get(col),
                DEFAULT_FEATURE_VALUES.get(col, 0.0),
            )
            for col in FEATURE_COLUMNS
        ]
        return np.array([values], dtype=np.float64)

    def _assign_risk_tier(self, score: float) -> str:
        """Map an anomaly score to a risk tier string."""
        if score < self.thresholds["SAFE"]:
            return "SAFE"
        elif score < self.thresholds["WATCH"]:
            return "WATCH"
        elif score < self.thresholds["SUSPECT"]:
            return "SUSPECT"
        else:
            return "CRITICAL"

    @staticmethod
    def _sigmoid_normalize(x: float, scale: float = 1.0) -> float:
        """Smooth logistic sigmoid normalization centered around 0."""
        # x > 0 means anomaly, x < 0 means inlier
        z = -x * scale
        if z > 709.0:
            return 0.0
        if z < -709.0:
            return 1.0
        return 1.0 / (1.0 + math.exp(z))

    def get_stats(self) -> Dict[str, Any]:
        """Return runtime scoring statistics."""
        with self._lock:
            return {
                "total_scored": self.total_scored,
                "total_anomalies": self.total_anomalies,
                "anomaly_rate": (
                    self.total_anomalies / max(1, self.total_scored)
                ),
                "scoring_mode": "ml" if self._ml_mode else "heuristic",
                "is_ml_mode": self._ml_mode,
            }
