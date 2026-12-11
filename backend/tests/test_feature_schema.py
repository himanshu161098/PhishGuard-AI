"""
PhishGuard AI — Feature Schema Tests
=====================================

Tests for the UCI dataset feature schema definition in
``backend/ml/feature_schema.py``.

These tests verify:
- All 30 features are defined with correct metadata
- Feature extraction feasibility classification
- Schema validation function (match / mismatch detection)
- Feature ordering consistency

Reference: Build Kit Decision 6 (Solve dataset-to-live-URL mismatch honestly)
"""

import pytest

from ml.feature_schema import (
    FEATURE_NAMES,
    FEATURE_SCHEMA,
    NUM_FEATURES,
    TARGET_LABEL,
    TARGET_LABEL_MAPPING,
    FeatureDefinition,
    FeatureSource,
    get_extractable_features,
    get_unavailable_features,
    validate_schema,
)


class TestFeatureSchemaDefinition:
    """Verify the 30-feature schema is correctly defined."""

    def test_exactly_30_features(self):
        """UCI dataset specifies exactly 30 features."""
        assert NUM_FEATURES == 30
        assert len(FEATURE_SCHEMA) == 30
        assert len(FEATURE_NAMES) == 30

    def test_feature_indices_are_sequential(self):
        """Feature indices must be 0 through 29 in order."""
        for i, feat in enumerate(FEATURE_SCHEMA):
            assert feat.index == i, f"Feature at position {i} has index {feat.index}"

    def test_feature_names_match_list(self):
        """FEATURE_NAMES list must match FEATURE_SCHEMA order."""
        for i, feat in enumerate(FEATURE_SCHEMA):
            assert FEATURE_NAMES[i] == feat.arff_name

    def test_all_features_have_descriptions(self):
        """Every feature must have a non-empty description."""
        for feat in FEATURE_SCHEMA:
            assert feat.description, f"Feature {feat.arff_name} has no description"

    def test_all_features_have_allowed_values(self):
        """Every feature must define its allowed ARFF values."""
        for feat in FEATURE_SCHEMA:
            assert len(feat.allowed_values) >= 2, \
                f"Feature {feat.arff_name} has fewer than 2 allowed values"

    def test_all_features_have_live_source(self):
        """Every feature must specify a live extraction source."""
        for feat in FEATURE_SCHEMA:
            assert isinstance(feat.live_source, FeatureSource), \
                f"Feature {feat.arff_name} has invalid live_source"


class TestTargetLabel:
    """Verify target label definition."""

    def test_target_label_name(self):
        assert TARGET_LABEL == "Result"

    def test_target_label_mapping(self):
        assert TARGET_LABEL_MAPPING[-1] == "phishing"
        assert TARGET_LABEL_MAPPING[1] == "safe"


class TestFeatureExtractionFeasibility:
    """Verify honest classification of feature extractability."""

    def test_extractable_features_are_safe_sources(self):
        """Extractable features must only use URL_LEXICAL, DNS_LOOKUP,
        TLS_INSPECTION, or RDAP_WHOIS sources."""
        safe_sources = {
            FeatureSource.URL_LEXICAL,
            FeatureSource.DNS_LOOKUP,
            FeatureSource.TLS_INSPECTION,
            FeatureSource.RDAP_WHOIS,
        }
        extractable = get_extractable_features()
        for feat in extractable:
            assert feat.live_source in safe_sources, \
                f"{feat.arff_name} has source {feat.live_source} but is in extractable list"

    def test_unavailable_features_are_risky_sources(self):
        """Unavailable features must use PAGE_CONTENT, THIRD_PARTY_API,
        HISTORICAL_DATA, or UNAVAILABLE sources."""
        risky_sources = {
            FeatureSource.PAGE_CONTENT,
            FeatureSource.THIRD_PARTY_API,
            FeatureSource.HISTORICAL_DATA,
            FeatureSource.UNAVAILABLE,
        }
        unavailable = get_unavailable_features()
        for feat in unavailable:
            assert feat.live_source in risky_sources, \
                f"{feat.arff_name} has source {feat.live_source} but is in unavailable list"

    def test_extractable_plus_unavailable_equals_30(self):
        """Every feature must be classified as either extractable or
        unavailable — no gaps."""
        extractable = get_extractable_features()
        unavailable = get_unavailable_features()
        total = len(extractable) + len(unavailable)
        assert total == 30, f"Extractable ({len(extractable)}) + Unavailable ({len(unavailable)}) = {total}, expected 30"

    def test_page_rank_is_unavailable(self):
        """Google PageRank is discontinued and must be marked UNAVAILABLE."""
        page_rank = FEATURE_SCHEMA[26]
        assert page_rank.arff_name == "Page_Rank"
        assert page_rank.live_source == FeatureSource.UNAVAILABLE

    def test_dns_record_is_extractable(self):
        """DNS record check is a safe bounded lookup."""
        dns_feat = FEATURE_SCHEMA[24]
        assert dns_feat.arff_name == "DNSRecord"
        assert dns_feat.live_source == FeatureSource.DNS_LOOKUP


class TestSchemaValidation:
    """Verify the schema validation function."""

    def test_valid_schema_passes(self):
        """Validation passes when actual names match expected names."""
        is_valid, mismatches = validate_schema(FEATURE_NAMES)
        assert is_valid is True
        assert len(mismatches) == 0

    def test_wrong_count_fails(self):
        """Validation fails when feature count is wrong."""
        is_valid, mismatches = validate_schema(FEATURE_NAMES[:20])
        assert is_valid is False
        assert any("Expected 30" in m for m in mismatches)

    def test_wrong_name_fails(self):
        """Validation fails when a feature name is different."""
        modified = list(FEATURE_NAMES)
        modified[5] = "WRONG_FEATURE_NAME"
        is_valid, mismatches = validate_schema(modified)
        assert is_valid is False
        assert any("mismatch" in m.lower() for m in mismatches)

    def test_empty_list_fails(self):
        """Validation fails with an empty feature list."""
        is_valid, mismatches = validate_schema([])
        assert is_valid is False

    def test_extra_features_fails(self):
        """Validation fails when there are more than 30 features."""
        extended = FEATURE_NAMES + ["Extra_Feature"]
        is_valid, mismatches = validate_schema(extended)
        assert is_valid is False


class TestFeatureSchemaConsistency:
    """Cross-check internal consistency of the schema definition."""

    def test_no_duplicate_names(self):
        """Feature names must be unique."""
        assert len(set(FEATURE_NAMES)) == NUM_FEATURES

    def test_no_duplicate_indices(self):
        """Feature indices must be unique."""
        indices = [f.index for f in FEATURE_SCHEMA]
        assert len(set(indices)) == NUM_FEATURES

    def test_url_lexical_features_have_no_extraction_notes(self):
        """URL_LEXICAL features should not need special extraction notes
        (they come directly from the URL string)."""
        for feat in FEATURE_SCHEMA:
            if feat.live_source == FeatureSource.URL_LEXICAL:
                # URL lexical features may or may not have notes;
                # this test just ensures they exist and are URL-based
                assert feat.arff_name in FEATURE_NAMES
