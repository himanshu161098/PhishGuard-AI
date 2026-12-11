"""
PhishGuard AI — ARFF Dataset Loader & Preprocessing Pipeline
=============================================================

Loads the official UCI Phishing Websites ARFF dataset, validates its
schema against ``ml.feature_schema``, inspects dataset integrity
(dimensions, missing values, duplicates, class distribution), and
produces a reproducible stratified train/test split.

Note: Uses a pure-Python ARFF parser so dataset loading and validation
do not depend on ``scipy.io.arff``.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from ml.feature_schema import (
    FEATURE_NAMES,
    TARGET_LABEL,
    validate_schema,
)


@dataclass
class ARFFDataset:
    """In-memory representation of a loaded ARFF dataset."""

    relation: str
    attributes: list[tuple[str, list[str]]]
    df: pd.DataFrame
    source_path: str
    sha256: str


@dataclass
class DatasetInspectionReport:
    """Integrity and schema validation summary for the loaded dataset."""

    source_path: str
    sha256: str
    relation: str
    num_rows: int
    num_features: int
    label_column: str
    schema_valid: bool
    schema_mismatches: list[str]
    missing_values_count: int
    duplicate_rows_count: int
    unique_rows_count: int
    class_distribution: dict[int, int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_path": self.source_path,
            "sha256": self.sha256,
            "relation": self.relation,
            "num_rows": self.num_rows,
            "num_features": self.num_features,
            "label_column": self.label_column,
            "schema_valid": self.schema_valid,
            "schema_mismatches": self.schema_mismatches,
            "missing_values_count": self.missing_values_count,
            "duplicate_rows_count": self.duplicate_rows_count,
            "unique_rows_count": self.unique_rows_count,
            "class_distribution": {
                str(k): v for k, v in self.class_distribution.items()
            },
        }


def compute_sha256(file_path: Path) -> str:
    """Compute SHA-256 hex digest of a file."""
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _parse_attribute_line(line: str) -> tuple[str, list[str]]:
    """Parse an ARFF ``@attribute <name> {v1,v2,...}`` line."""
    match = re.match(
        r"@attribute\s+(['\"]?)([^\s'\"]+)\1\s+\{([^}]+)\}",
        line.strip(),
        re.IGNORECASE,
    )
    if not match:
        raise ValueError(f"Unsupported or malformed @attribute line: {line}")
    name = match.group(2)
    values = [v.strip() for v in match.group(3).split(",") if v.strip()]
    return name, values


def load_arff(file_path: str | Path) -> ARFFDataset:
    """
    Parse an ARFF file into an ``ARFFDataset``.

    Raises
    ------
    FileNotFoundError
        If ``file_path`` does not exist.
    ValueError
        If the ARFF header or data rows are malformed or contain missing values.
    """
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Dataset file not found: {path}")

    relation = ""
    attributes: list[tuple[str, list[str]]] = []
    rows: list[list[int]] = []
    in_data = False
    missing_count = 0

    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line_num, raw_line in enumerate(f, start=1):
            line = raw_line.strip()
            if not line or line.startswith("%"):
                continue

            lower = line.lower()
            if lower.startswith("@relation"):
                relation = line.split(None, 1)[1].strip()
            elif lower.startswith("@attribute"):
                attributes.append(_parse_attribute_line(line))
            elif lower == "@data":
                in_data = True
            elif in_data:
                parts = [p.strip() for p in line.split(",")]
                if len(parts) != len(attributes):
                    raise ValueError(
                        f"Row at line {line_num} has {len(parts)} values, "
                        f"expected {len(attributes)}."
                    )
                if "?" in parts:
                    missing_count += 1
                    raise ValueError(
                        f"Missing value '?' found at line {line_num}."
                    )
                try:
                    rows.append([int(p) for p in parts])
                except ValueError as exc:
                    raise ValueError(
                        f"Non-integer value at line {line_num}: {exc}"
                    ) from exc

    if not attributes or not in_data or not rows:
        raise ValueError(f"Invalid or empty ARFF file: {path}")

    col_names = [name for name, _ in attributes]
    df = pd.DataFrame(rows, columns=col_names)

    return ARFFDataset(
        relation=relation,
        attributes=attributes,
        df=df,
        source_path=str(path),
        sha256=compute_sha256(path),
    )


def inspect_dataset(dataset: ARFFDataset) -> DatasetInspectionReport:
    """
    Validate dataset schema and compute integrity statistics.

    Does NOT modify or drop any records.
    """
    col_names = list(dataset.df.columns)
    feature_cols = col_names[:-1]
    label_col = col_names[-1]

    schema_valid, mismatches = validate_schema(feature_cols)
    if label_col != TARGET_LABEL:
        schema_valid = False
        mismatches.append(
            f"Label column mismatch: expected '{TARGET_LABEL}', got '{label_col}'."
        )

    missing_count = int(dataset.df.isna().sum().sum())
    dup_count = int(dataset.df.duplicated().sum())
    unique_count = int(len(dataset.df) - dup_count)

    vc = dataset.df[label_col].value_counts().to_dict()
    class_dist = {int(k): int(v) for k, v in vc.items()}

    return DatasetInspectionReport(
        source_path=dataset.source_path,
        sha256=dataset.sha256,
        relation=dataset.relation,
        num_rows=len(dataset.df),
        num_features=len(feature_cols),
        label_column=label_col,
        schema_valid=schema_valid,
        schema_mismatches=mismatches,
        missing_values_count=missing_count,
        duplicate_rows_count=dup_count,
        unique_rows_count=unique_count,
        class_distribution=class_dist,
    )


def stratified_train_test_split(
    X: np.ndarray,
    y: np.ndarray,
    test_size: float = 0.2,
    random_state: int = 42,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """
    Reproducible stratified train/test split implemented in NumPy.

    Preserves class proportions without external solver dependencies.
    """
    if not 0.0 < test_size < 1.0:
        raise ValueError("test_size must be between 0 and 1.")

    rng = np.random.default_rng(random_state)
    train_indices: list[int] = []
    test_indices: list[int] = []

    for cls in np.unique(y):
        cls_idx = np.where(y == cls)[0]
        rng.shuffle(cls_idx)
        n_test = max(1, int(round(len(cls_idx) * test_size)))
        test_indices.extend(cls_idx[:n_test].tolist())
        train_indices.extend(cls_idx[n_test:].tolist())

    rng.shuffle(train_indices)
    rng.shuffle(test_indices)

    return (
        X[train_indices],
        X[test_indices],
        y[train_indices],
        y[test_indices],
    )


def prepare_features_and_labels(
    dataset: ARFFDataset,
    feature_subset: list[str] | None = None,
    test_size: float = 0.2,
    random_state: int = 42,
) -> dict[str, Any]:
    """
    Validate schema, select ordered features, map labels, and split data.

    Label encoding:
    - UCI ``-1`` (phishing) -> ``1`` (positive phishing class)
    - UCI ``1``  (safe)     -> ``0`` (negative safe class)
    """
    report = inspect_dataset(dataset)
    if not report.schema_valid:
        raise ValueError(
            f"Dataset schema validation failed: {report.schema_mismatches}"
        )

    selected_features = feature_subset if feature_subset is not None else list(FEATURE_NAMES)
    for feat in selected_features:
        if feat not in dataset.df.columns:
            raise ValueError(f"Requested feature '{feat}' not found in dataset.")

    X = dataset.df[selected_features].to_numpy(dtype=np.int64)
    raw_y = dataset.df[TARGET_LABEL].to_numpy(dtype=np.int64)
    # Map UCI {-1: phishing, 1: safe} -> {1: phishing, 0: safe}
    y = np.where(raw_y == -1, 1, 0).astype(np.int64)

    X_train, X_test, y_train, y_test = stratified_train_test_split(
        X, y, test_size=test_size, random_state=random_state
    )

    return {
        "feature_names": selected_features,
        "X_train": X_train,
        "X_test": X_test,
        "y_train": y_train,
        "y_test": y_test,
        "inspection": report,
        "label_mapping": {"phishing": 1, "safe": 0, "uci_phishing": -1, "uci_safe": 1},
    }
