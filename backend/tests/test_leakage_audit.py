"""
PhishGuard AI — ML Duplicate Leakage & Reproducibility Tests
=============================================================
"""

import numpy as np

from ml.leakage_audit import _grouped_stratified_split, audit_feature_overlap


class TestLeakageAudit:
    """Verify grouped split eliminates feature-vector overlap."""

    def test_grouped_split_has_zero_overlap(self):
        # Create dataset with intentional duplicate feature rows
        rng = np.random.default_rng(123)
        base_rows = rng.choice([-1, 0, 1], size=(50, 9))
        X = np.repeat(base_rows, repeats=4, axis=0)  # 200 rows, 50 unique groups
        y = np.array([1 if i % 2 == 0 else 0 for i in range(200)])

        X_tr, X_te, y_tr, y_te = _grouped_stratified_split(X, y, test_size=0.2, random_state=42)
        overlap = audit_feature_overlap(X_tr, X_te)

        assert overlap["overlapping_unique_groups"] == 0
        assert overlap["test_rows_present_in_train"] == 0
        assert overlap["crossed_split_boundary"] is False
        assert len(X_tr) + len(X_te) == 200

    def test_overlap_detector_catches_duplicates(self):
        X_train = np.array([[1, 1, -1], [-1, 0, 1]])
        X_test = np.array([[1, 1, -1], [0, 0, 0]])
        overlap = audit_feature_overlap(X_train, X_test)
        assert overlap["overlapping_unique_groups"] == 1
        assert overlap["test_rows_present_in_train"] == 1
        assert overlap["crossed_split_boundary"] is True
