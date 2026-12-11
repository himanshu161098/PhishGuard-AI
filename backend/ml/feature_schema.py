"""
PhishGuard AI — UCI Phishing Websites Feature Schema
=====================================================

This module defines the **expected** 30-feature schema of the UCI Phishing
Websites Dataset (ARFF format, 11,055 records).

IMPORTANT
---------
The exact attribute names and encodings below are based on the published
UCI dataset specification.  When the official ``.arff`` file is loaded in
Phase 2, the ``validate_schema()`` function will compare the actual ARFF
header against this definition and **fail loudly** if there is any mismatch
rather than silently using wrong column mappings.

Each feature also carries metadata about whether it can be **honestly
extracted** from a live raw URL versus requiring page content, third-party
APIs, or historical data.  This drives the ``DATASET_FEATURE_MAPPING.md``
documentation and the live-inference feature extractor.

Reference
---------
Build Kit — Decision 6 (Solve the dataset-to-live-URL mismatch honestly)
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Optional


class FeatureSource(str, Enum):
    """Where a feature value can be obtained for a live URL."""
    URL_LEXICAL = "url_lexical"            # Directly from the URL string
    DNS_LOOKUP = "dns_lookup"              # Safe bounded DNS query
    TLS_INSPECTION = "tls_inspection"      # Passive TLS handshake metadata
    RDAP_WHOIS = "rdap_whois"              # Domain registration lookup
    PAGE_CONTENT = "page_content"          # Requires fetching page HTML (risky)
    THIRD_PARTY_API = "third_party_api"    # Requires external paid/free API
    HISTORICAL_DATA = "historical_data"    # Requires historical web data
    UNAVAILABLE = "unavailable"            # Cannot be safely/reliably obtained


@dataclass(frozen=True)
class FeatureDefinition:
    """Metadata for one ARFF dataset feature."""
    index: int                             # 0-based position in feature vector
    arff_name: str                         # Exact attribute name in ARFF header
    description: str                       # Human-readable explanation
    allowed_values: tuple                  # e.g. (-1, 0, 1)
    live_source: FeatureSource             # How to get this for a live URL
    live_extraction_notes: Optional[str] = None  # Caveats for live extraction


# ── Expected 30 Features (UCI Phishing Websites Dataset) ──────
#
# NOTE: These names match the commonly published UCI ARFF schema.
# Phase 2 will validate against the actual file header.  If the
# actual file uses different names, the validator will report the
# mismatch and we will update this definition — never silently
# assume a mapping.

FEATURE_SCHEMA: list[FeatureDefinition] = [
    FeatureDefinition(
        0, "having_IP_Address", "URL uses IP address instead of domain",
        (-1, 1), FeatureSource.URL_LEXICAL,
    ),
    FeatureDefinition(
        1, "URL_Length", "Length of the full URL",
        (-1, 0, 1), FeatureSource.URL_LEXICAL,
    ),
    FeatureDefinition(
        2, "Shortining_Service", "URL uses a URL shortening service",
        (-1, 1), FeatureSource.URL_LEXICAL,
    ),
    FeatureDefinition(
        3, "having_At_Symbol", "URL contains '@' symbol",
        (-1, 1), FeatureSource.URL_LEXICAL,
    ),
    FeatureDefinition(
        4, "double_slash_redirecting", "'//' redirect position in URL",
        (-1, 1), FeatureSource.URL_LEXICAL,
    ),
    FeatureDefinition(
        5, "Prefix_Suffix", "Domain uses '-' (dash) as prefix/suffix",
        (-1, 1), FeatureSource.URL_LEXICAL,
    ),
    FeatureDefinition(
        6, "having_Sub_Domain", "Number of sub-domains in URL",
        (-1, 0, 1), FeatureSource.URL_LEXICAL,
    ),
    FeatureDefinition(
        7, "SSLfinal_State", "HTTPS and SSL/TLS certificate trust state",
        (-1, 0, 1), FeatureSource.TLS_INSPECTION,
        "Passive TLS handshake; check issuer trust and validity period.",
    ),
    FeatureDefinition(
        8, "Domain_registeration_length", "Domain registration duration",
        (-1, 1), FeatureSource.RDAP_WHOIS,
        "RDAP/WHOIS query with bounded timeout; may be unavailable.",
    ),
    FeatureDefinition(
        9, "Favicon", "Favicon loaded from external domain",
        (-1, 1), FeatureSource.PAGE_CONTENT,
        "Requires fetching page HTML to inspect <link> tags.",
    ),
    FeatureDefinition(
        10, "port", "Non-standard port usage",
        (-1, 1), FeatureSource.URL_LEXICAL,
    ),
    FeatureDefinition(
        11, "HTTPS_token", "HTTPS token in domain part of URL",
        (-1, 1), FeatureSource.URL_LEXICAL,
    ),
    FeatureDefinition(
        12, "Request_URL", "Percentage of external resource requests",
        (-1, 1), FeatureSource.PAGE_CONTENT,
        "Requires parsing page HTML for img/script/link src attributes.",
    ),
    FeatureDefinition(
        13, "URL_of_Anchor", "Percentage of anchor URLs pointing externally",
        (-1, 0, 1), FeatureSource.PAGE_CONTENT,
        "Requires parsing page HTML for <a> href attributes.",
    ),
    FeatureDefinition(
        14, "Links_in_tags", "Percentage of links in meta/script/link tags",
        (-1, 0, 1), FeatureSource.PAGE_CONTENT,
        "Requires fetching and parsing page HTML.",
    ),
    FeatureDefinition(
        15, "SFH", "Server Form Handler target",
        (-1, 0, 1), FeatureSource.PAGE_CONTENT,
        "Requires inspecting form action attributes in page HTML.",
    ),
    FeatureDefinition(
        16, "Submitting_to_email", "Form submits to email (mailto:)",
        (-1, 1), FeatureSource.PAGE_CONTENT,
        "Requires inspecting form action attributes in page HTML.",
    ),
    FeatureDefinition(
        17, "Abnormal_URL", "URL hostname differs from WHOIS identity",
        (-1, 1), FeatureSource.RDAP_WHOIS,
        "Requires WHOIS/RDAP lookup and comparison with URL hostname.",
    ),
    FeatureDefinition(
        18, "Redirect", "Number of redirects",
        (-1, 0, 1), FeatureSource.PAGE_CONTENT,
        "Requires following HTTP redirects (bounded) to count hops.",
    ),
    FeatureDefinition(
        19, "on_mouseover", "JavaScript onMouseOver modifies status bar",
        (-1, 1), FeatureSource.PAGE_CONTENT,
        "Requires fetching and inspecting page JavaScript.",
    ),
    FeatureDefinition(
        20, "RightClick", "Right-click disabled via JavaScript",
        (-1, 1), FeatureSource.PAGE_CONTENT,
        "Requires fetching and inspecting page JavaScript.",
    ),
    FeatureDefinition(
        21, "popUpWidnow", "Pop-up window with form fields",
        (-1, 1), FeatureSource.PAGE_CONTENT,
        "Requires fetching and inspecting page JavaScript.",
    ),
    FeatureDefinition(
        22, "Iframe", "Use of invisible iframe",
        (-1, 1), FeatureSource.PAGE_CONTENT,
        "Requires fetching and inspecting page HTML.",
    ),
    FeatureDefinition(
        23, "age_of_domain", "Age of the domain",
        (-1, 1), FeatureSource.RDAP_WHOIS,
        "RDAP/WHOIS creation date query with bounded timeout.",
    ),
    FeatureDefinition(
        24, "DNSRecord", "Whether DNS record exists for the domain",
        (-1, 1), FeatureSource.DNS_LOOKUP,
        "Safe bounded DNS A-record lookup.",
    ),
    FeatureDefinition(
        25, "web_traffic", "Website traffic ranking (e.g. Alexa)",
        (-1, 0, 1), FeatureSource.THIRD_PARTY_API,
        "Alexa is discontinued; requires alternative traffic API or is unavailable.",
    ),
    FeatureDefinition(
        26, "Page_Rank", "Google PageRank of the domain",
        (-1, 1), FeatureSource.UNAVAILABLE,
        "Google PageRank API is discontinued. Feature cannot be obtained.",
    ),
    FeatureDefinition(
        27, "Google_Index", "Whether the page is indexed by Google",
        (-1, 1), FeatureSource.THIRD_PARTY_API,
        "Requires Google Search API or scraping (ToS concern).",
    ),
    FeatureDefinition(
        28, "Links_pointing_to_page", "Number of external links to the page",
        (-1, 0, 1), FeatureSource.THIRD_PARTY_API,
        "Requires backlink API (Moz, Ahrefs, etc.).",
    ),
    FeatureDefinition(
        29, "Statistical_report", "Host in known phishing statistical reports",
        (-1, 1), FeatureSource.THIRD_PARTY_API,
        "Requires PhishTank, APWG, or similar threat-intel feed.",
    ),
]

# Target label definition
TARGET_LABEL = "Result"
TARGET_LABEL_MAPPING = {
    -1: "phishing",
    1: "safe",
}

# Quick-access ordered feature name list (for vector alignment)
FEATURE_NAMES: list[str] = [f.arff_name for f in FEATURE_SCHEMA]
NUM_FEATURES: int = len(FEATURE_SCHEMA)


# ── Feature Extraction Feasibility Summary ────────────────────

def get_extractable_features() -> list[FeatureDefinition]:
    """Return features that CAN be honestly extracted from a live URL."""
    extractable_sources = {
        FeatureSource.URL_LEXICAL,
        FeatureSource.DNS_LOOKUP,
        FeatureSource.TLS_INSPECTION,
        FeatureSource.RDAP_WHOIS,
    }
    return [f for f in FEATURE_SCHEMA if f.live_source in extractable_sources]


def get_unavailable_features() -> list[FeatureDefinition]:
    """Return features that CANNOT be honestly extracted from a live URL."""
    unavailable_sources = {
        FeatureSource.PAGE_CONTENT,
        FeatureSource.THIRD_PARTY_API,
        FeatureSource.HISTORICAL_DATA,
        FeatureSource.UNAVAILABLE,
    }
    return [f for f in FEATURE_SCHEMA if f.live_source in unavailable_sources]


def validate_schema(actual_feature_names: list[str]) -> tuple[bool, list[str]]:
    """
    Compare actual ARFF feature names against the expected schema.

    Returns
    -------
    (is_valid, mismatches)
        ``is_valid`` is True only if all 30 features match exactly.
        ``mismatches`` lists human-readable descriptions of differences.
    """
    mismatches: list[str] = []

    if len(actual_feature_names) != NUM_FEATURES:
        mismatches.append(
            f"Expected {NUM_FEATURES} features, got {len(actual_feature_names)}."
        )

    for i, expected in enumerate(FEATURE_NAMES):
        if i >= len(actual_feature_names):
            mismatches.append(f"Feature [{i}] missing: expected '{expected}'.")
        elif actual_feature_names[i] != expected:
            mismatches.append(
                f"Feature [{i}] mismatch: expected '{expected}', "
                f"got '{actual_feature_names[i]}'."
            )

    return (len(mismatches) == 0, mismatches)
