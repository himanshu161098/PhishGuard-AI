"""
PhishGuard AI — ARFF Loader & Preprocessing Tests
==================================================
"""

from pathlib import Path
import numpy as np
import pytest

from ml.data_preprocessing import (
    inspect_dataset,
    load_arff,
    prepare_features_and_labels,
    stratified_train_test_split,
)
from ml.feature_extraction import LIVE_LEXICAL_FEATURES
from ml.feature_schema import FEATURE_NAMES


DATASET_PATH = Path(__file__).resolve().parent.parent / "data" / "Training Dataset.arff"


class TestARFFLoaderAndValidator:
    """Verify loading and validation of the official UCI dataset."""

    @pytest.mark.skipif(not DATASET_PATH.exists(), reason="UCI dataset not present")
    def test_load_official_dataset_dimensions(self):
        ds = load_arff(DATASET_PATH)
        assert ds.df.shape == (11055, 31)
        assert ds.relation == "phishing"

    @pytest.mark.skipif(not DATASET_PATH.exists(), reason="UCI dataset not present")
    def test_inspect_official_dataset_integrity(self):
        ds = load_arff(DATASET_PATH)
        report = inspect_dataset(ds)
        assert report.schema_valid is True
        assert report.schema_mismatches == []
        assert report.missing_values_count == 0
        assert report.num_rows == 11055
        assert report.num_features == 30
        assert report.class_distribution == {-1: 4898, 1: 6157}

    @pytest.mark.skipif(not DATASET_PATH.exists(), reason="UCI dataset not present")
    def test_reproducible_stratified_split_30_features(self):
        ds = load_arff(DATASET_PATH)
        p1 = prepare_features_and_labels(ds, feature_subset=FEATURE_NAMES, random_state=42)
        p2 = prepare_features_and_labels(ds, feature_subset=FEATURE_NAMES, random_state=42)
        assert p1["X_train"].shape == (8844, 30)
        assert p1["X_test"].shape == (2211, 30)
        assert np.array_equal(p1["X_train"], p2["X_train"])
        assert np.array_equal(p1["y_test"], p2["y_test"])

    @pytest.mark.skipif(not DATASET_PATH.exists(), reason="UCI dataset not present")
    def test_prepare_9_lexical_features(self):
        ds = load_arff(DATASET_PATH)
        prep = prepare_features_and_labels(ds, feature_subset=LIVE_LEXICAL_FEATURES, random_state=42)
        assert prep["X_train"].shape == (8844, 9)
        assert prep["X_test"].shape == (2211, 9)

    def test_missing_file_raises(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            load_arff(tmp_path / "does_not_exist.arff")

    def test_malformed_arff_with_missing_value_raises(self, tmp_path):
        bad_arff = tmp_path / "bad.arff"
        bad_arff.write_text(
            "@relation test\n@attribute a {-1,1}\n@attribute Result {-1,1}\n@data\n?,1\n",
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="Missing value"):
            load_arff(bad_arff)

    def test_stratified_split_preserves_class_ratio(self):
        X = np.arange(100).reshape(100, 1)
        y = np.array([0] * 70 + [1] * 30)
        X_tr, X_te, y_tr, y_te = stratified_train_test_split(X, y, test_size=0.2, random_state=7)
        assert len(y_tr) == 80
        assert len(y_te) == 20
        assert np.sum(y_te == 1) == 6
        assert np.sum(y_te == 0) == 14
