"""
PhishGuard AI — ML Duplicate Leakage & Reproducibility Audit
=============================================================

Audits the UCI Phishing Websites dataset (11,055 rows) for:
1. Train/test feature-vector overlap under the original 80/20 random
   stratified split.
2. Leakage-resistant evaluation using grouped splitting (keeping all
   identical feature-vector rows in the same partition, ensuring 0 overlap).
3. Comparison between original random-split metrics and leakage-resistant
   grouped-split metrics (preserving both reports separately).
4. Reproducibility verification of saved Joblib artifacts, seeds,
   parameters, and label mappings.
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


def _row_tuples(X: np.ndarray) -> list[tuple[int, ...]]:
    """Convert 2D integer array into hashable row tuples."""
    return [tuple(int(v) for v in row) for row in X]


def _compute_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, Any]:
    """Compute classification metrics and confusion matrix."""
    _, accuracy_score, confusion_matrix, f1_score, precision_score, recall_score = _require_sklearn()
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1])
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 6),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 6),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 6),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 6),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "false_positive_rate": round(fpr, 6),
        "false_negative_rate": round(fnr, 6),
    }


def _grouped_stratified_split(
    X: np.ndarray,
    y: np.ndarray,
    test_size: float = 0.2,
    random_state: int = 42,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """
    Split rows into train and test such that ALL identical feature vectors
    stay in the same partition (zero train/test feature-vector overlap), while
    stratifying groups by their majority class label.
    """
    groups: dict[tuple[int, ...], list[int]] = {}
    for idx, row in enumerate(_row_tuples(X)):
        groups.setdefault(row, []).append(idx)

    # Assign each unique feature-vector group to its majority class for stratification
    pos_groups: list[list[int]] = []
    neg_groups: list[list[int]] = []
    for idxs in groups.values():
        maj_label = 1 if np.mean(y[idxs]) >= 0.5 else 0
        if maj_label == 1:
            pos_groups.append(idxs)
        else:
            neg_groups.append(idxs)

    rng = np.random.default_rng(random_state)
    train_idx: list[int] = []
    test_idx: list[int] = []

    for grp_list in (neg_groups, pos_groups):
        order = np.arange(len(grp_list))
        rng.shuffle(order)
        total_rows = sum(len(g) for g in grp_list)
        target_test = int(round(total_rows * test_size))
        acc_test = 0
        for pos_i in order:
            g = grp_list[pos_i]
            if acc_test < target_test:
                test_idx.extend(g)
                acc_test += len(g)
            else:
                train_idx.extend(g)

    rng.shuffle(train_idx)
    rng.shuffle(test_idx)
    return X[train_idx], X[test_idx], y[train_idx], y[test_idx]


def audit_feature_overlap(X_train: np.ndarray, X_test: np.ndarray) -> dict[str, Any]:
    """Measure exact feature-vector overlap between train and test partitions."""
    train_tuples = _row_tuples(X_train)
    test_tuples = _row_tuples(X_test)
    train_set = set(train_tuples)
    test_set = set(test_tuples)
    overlapping_groups = train_set & test_set
    leaked_test_rows = sum(1 for t in test_tuples if t in train_set)

    return {
        "train_rows": len(train_tuples),
        "test_rows": len(test_tuples),
        "unique_feature_groups_train": len(train_set),
        "unique_feature_groups_test": len(test_set),
        "overlapping_unique_groups": len(overlapping_groups),
        "test_rows_present_in_train": leaked_test_rows,
        "test_leakage_percentage": round((leaked_test_rows / len(test_tuples)) * 100, 2)
        if test_tuples
        else 0.0,
        "crossed_split_boundary": len(overlapping_groups) > 0,
    }


def run_leakage_and_reproducibility_audit(
    dataset_path: str | Path | None = None,
    models_dir: str | Path | None = None,
    reports_dir: str | Path | None = None,
    random_state: int = 42,
    test_size: float = 0.2,
) -> dict[str, Any]:
    """Execute the full duplicate-leakage and reproducibility audit."""
    arff_path = Path(dataset_path) if dataset_path else DATA_DIR / "Training Dataset.arff"
    in_models = Path(models_dir) if models_dir else MODELS_DIR
    out_reports = Path(reports_dir) if reports_dir else REPORTS_DIR
    out_reports.mkdir(parents=True, exist_ok=True)

    dataset = load_arff(arff_path)

    orig_report_path = out_reports / "ml_evaluation_report.json"
    orig_report = {}
    if orig_report_path.exists():
        orig_report = json.loads(orig_report_path.read_text(encoding="utf-8"))

    configs = [
        ("benchmark_30", list(FEATURE_NAMES), "phishing_rf_30_benchmark.joblib", "rf-30-benchmark-v1"),
        ("live_lexical_9", list(LIVE_LEXICAL_FEATURES), "phishing_rf_9_live.joblib", "rf-9-live-v1"),
    ]

    audit_results: dict[str, Any] = {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "dataset_path": str(arff_path),
        "split_config": {"test_size": test_size, "random_state": random_state},
        "models": {},
    }

    for key, feature_subset, filename, expected_version in configs:
        prep = prepare_features_and_labels(
            dataset,
            feature_subset=feature_subset,
            test_size=test_size,
            random_state=random_state,
        )
        X_train_rand, X_test_rand = prep["X_train"], prep["X_test"]
        y_train_rand, y_test_rand = prep["y_train"], prep["y_test"]

        # 1. Overlap in original random split
        rand_overlap = audit_feature_overlap(X_train_rand, X_test_rand)

        # 2. Reproducibility check against saved Joblib artifact
        model_file = in_models / filename
        artifact = joblib.load(model_file)
        loaded_clf = artifact["model"]
        repro_pred = loaded_clf.predict(X_test_rand)
        repro_metrics = _compute_metrics(y_test_rand, repro_pred)
        recorded_metrics = orig_report.get("models", {}).get(key, {}).get("metrics", {})

        metrics_match = all(
            repro_metrics.get(m) == recorded_metrics.get(m)
            for m in ("accuracy", "precision", "recall", "f1_score", "confusion_matrix")
        ) if recorded_metrics else None

        reproducibility = {
            "artifact_path": str(model_file),
            "model_version": artifact.get("model_version"),
            "version_matches_expected": artifact.get("model_version") == expected_version,
            "feature_names_match": list(artifact.get("feature_names", [])) == feature_subset,
            "label_mapping": artifact.get("label_mapping"),
            "n_estimators": getattr(loaded_clf, "n_estimators", None),
            "random_state": getattr(loaded_clf, "random_state", None),
            "reproduced_metrics_match_saved_report": metrics_match,
        }

        # 3. Leakage-resistant grouped split
        X_all = np.vstack([X_train_rand, X_test_rand])
        y_all = np.concatenate([y_train_rand, y_test_rand])
        X_train_grp, X_test_grp, y_train_grp, y_test_grp = _grouped_stratified_split(
            X_all, y_all, test_size=test_size, random_state=random_state
        )
        grp_overlap = audit_feature_overlap(X_train_grp, X_test_grp)

        RandomForestClassifier, *_ = _require_sklearn()
        grp_clf = RandomForestClassifier(
            n_estimators=200,
            random_state=random_state,
            n_jobs=-1,
        )
        grp_clf.fit(X_train_grp, y_train_grp)
        grp_pred = grp_clf.predict(X_test_grp)
        grp_metrics = _compute_metrics(y_test_grp, grp_pred)
        grp_metrics["train_samples"] = int(len(y_train_grp))
        grp_metrics["test_samples"] = int(len(y_test_grp))

        # 4. Deltas (leakage-resistant minus original random-split)
        deltas = {
            m: round(grp_metrics[m] - repro_metrics[m], 6)
            for m in ("accuracy", "precision", "recall", "f1_score", "false_positive_rate", "false_negative_rate")
        }

        audit_results["models"][key] = {
            "original_random_split_overlap": rand_overlap,
            "original_random_split_metrics": repro_metrics,
            "leakage_resistant_grouped_overlap": grp_overlap,
            "leakage_resistant_grouped_metrics": grp_metrics,
            "metric_deltas_grouped_minus_random": deltas,
            "reproducibility": reproducibility,
        }

    audit_path = out_reports / "ml_leakage_audit_report.json"
    with open(audit_path, "w", encoding="utf-8") as f:
        json.dump(audit_results, f, indent=2)

    return audit_results


if __name__ == "__main__":
    res = run_leakage_and_reproducibility_audit()
    print(json.dumps(res, indent=2))
