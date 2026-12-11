"""
PhishGuard AI — Random Forest Training & Evaluation Pipeline
=============================================================

Trains and evaluates TWO clearly distinguished Random Forest models from the
official UCI Phishing Websites dataset (``backend/data/Training Dataset.arff``):

1. **30-Feature Benchmark Model** (``phishing_rf_30_benchmark.joblib``):
   Preserves the original academic methodology using all 30 UCI attributes.
2. **Live-Extractable Lexical Model** (``phishing_rf_9_live.joblib``):
   Trained strictly on the 9 lexical URL features that can be extracted
   honestly from any raw URL without page scraping or external APIs.

Never hard-codes accuracy (e.g., 96.7%); computes and saves actual test-split
Accuracy, Precision, Recall, F1-score, Confusion Matrix, FPR, and FNR.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from config.settings import DATA_DIR, MODELS_DIR, REPORTS_DIR
from ml.data_preprocessing import load_arff, prepare_features_and_labels
from ml.feature_extraction import LIVE_LEXICAL_FEATURES
from ml.feature_schema import FEATURE_NAMES


def _require_sklearn():
    """Import scikit-learn with a clear diagnostic if blocked by OS policy."""
    try:
        from sklearn.ensemble import RandomForestClassifier
        from sklearn.metrics import (
            accuracy_score,
            confusion_matrix,
            f1_score,
            precision_score,
            recall_score,
        )
        return (
            RandomForestClassifier,
            accuracy_score,
            confusion_matrix,
            f1_score,
            precision_score,
            recall_score,
        )
    except ImportError as exc:
        raise RuntimeError(
            "scikit-learn could not be imported in this Python environment. "
            f"Original error: {exc}"
        ) from exc


def train_and_evaluate(
    dataset_path: str | Path | None = None,
    models_dir: str | Path | None = None,
    reports_dir: str | Path | None = None,
    n_estimators: int = 200,
    random_state: int = 42,
    test_size: float = 0.2,
) -> dict[str, Any]:
    """
    Run full training and evaluation for both 30-feature benchmark and
    live-extractable Random Forest models.
    """
    (
        RandomForestClassifier,
        accuracy_score,
        confusion_matrix,
        f1_score,
        precision_score,
        recall_score,
    ) = _require_sklearn()

    arff_path = Path(dataset_path) if dataset_path else DATA_DIR / "Training Dataset.arff"
    out_models = Path(models_dir) if models_dir else MODELS_DIR
    out_reports = Path(reports_dir) if reports_dir else REPORTS_DIR
    out_models.mkdir(parents=True, exist_ok=True)
    out_reports.mkdir(parents=True, exist_ok=True)

    dataset = load_arff(arff_path)

    results: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset_source": "UCI Machine Learning Repository (ID 327, DOI 10.24432/C51W2X, CC BY 4.0)",
        "models": {},
    }

    configs = [
        ("benchmark_30", list(FEATURE_NAMES), "phishing_rf_30_benchmark.joblib", "rf-30-benchmark-v1"),
        ("live_lexical_9", list(LIVE_LEXICAL_FEATURES), "phishing_rf_9_live.joblib", "rf-9-live-v1"),
    ]

    for key, feature_subset, filename, model_version in configs:
        prep = prepare_features_and_labels(
            dataset,
            feature_subset=feature_subset,
            test_size=test_size,
            random_state=random_state,
        )
        if "dataset_inspection" not in results:
            results["dataset_inspection"] = prep["inspection"].to_dict()

        X_train, X_test = prep["X_train"], prep["X_test"]
        y_train, y_test = prep["y_train"], prep["y_test"]

        clf = RandomForestClassifier(
            n_estimators=n_estimators,
            random_state=random_state,
            n_jobs=-1,
        )
        clf.fit(X_train, y_train)
        y_pred = clf.predict(X_test)

        cm = confusion_matrix(y_test, y_pred, labels=[0, 1])
        tn, fp, fn, tp = int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1])
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0

        metrics = {
            "accuracy": round(float(accuracy_score(y_test, y_pred)), 6),
            "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 6),
            "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 6),
            "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 6),
            "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
            "false_positive_rate": round(fpr, 6),
            "false_negative_rate": round(fnr, 6),
            "train_samples": int(len(y_train)),
            "test_samples": int(len(y_test)),
        }

        artifact = {
            "model": clf,
            "model_version": model_version,
            "feature_names": feature_subset,
            "label_mapping": prep["label_mapping"],
            "metrics": metrics,
            "trained_at": results["generated_at"],
        }
        model_file = out_models / filename
        joblib.dump(artifact, model_file)

        results["models"][key] = {
            "model_version": model_version,
            "model_path": str(model_file),
            "num_features": len(feature_subset),
            "feature_names": feature_subset,
            "metrics": metrics,
        }

    report_path = out_reports / "ml_evaluation_report.json"
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)

    return results


if __name__ == "__main__":
    summary = train_and_evaluate()
    print(json.dumps(summary, indent=2))
