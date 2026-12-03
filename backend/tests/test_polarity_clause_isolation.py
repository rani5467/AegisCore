"""P42 F-12 — polarity clause isolation.

The P42 audit found that ``_NEG_KEYWORDS_RE`` would mark a fact like
"xss canary echoed at /path but html-encoded (no direct injection)"
as NEGATIVE because the fact text contains "no injection" — even
though the fact also says the canary WAS reflected. The auditor's
examples:

* ``"XSS canary reflected but encoded"`` — POSITIVE (canary reflected)
* ``"XSS payload reflected and no exploitation was observed"`` — POSITIVE
  (canary reflected; "no exploitation" is scoped negation)
* ``"SQL injection not detected"`` — NEGATIVE (global "not detected")

The fix splits each fact into clauses and treats the presence of a
positive phrase in any clause WITHOUT a global negation as POSITIVE.
A "scoped negation" (``html-encoded``, ``no direct injection``) does
NOT cancel a positive phrase on its own.
"""

from __future__ import annotations

import pytest

from app.nexus.evidence import classify_polarity
from app.nexus.models import EvidencePolarity


def test_polarity_negative_global_negation():
    assert classify_polarity("SQL injection not detected") == EvidencePolarity.NEGATIVE.value
    assert classify_polarity("no vulnerabilities found in the response") == EvidencePolarity.NEGATIVE.value
    assert classify_polarity("scan result: negative") == EvidencePolarity.NEGATIVE.value


def test_polarity_positive_with_scoped_negation():
    """A fact with a positive phrase AND scoped negation in a
    different clause is POSITIVE — the scoped negation does NOT
    cancel the positive observation."""
    assert classify_polarity(
        "xss canary echoed at /path but html-encoded (no direct injection)"
    ) == EvidencePolarity.POSITIVE.value
    assert classify_polarity(
        "XSS payload reflected and no exploitation was observed"
    ) == EvidencePolarity.POSITIVE.value
    assert classify_polarity(
        "sql error signature observed in /products?id response, "
        "but the value was sanitized"
    ) == EvidencePolarity.POSITIVE.value


def test_polarity_positive_clear():
    assert classify_polarity(
        "sql injection confirmed via /rest/products?id=1"
    ) == EvidencePolarity.POSITIVE.value
    assert classify_polarity(
        "xss reflection detected in /search?q=foo"
    ) == EvidencePolarity.POSITIVE.value


def test_polarity_neutral_when_no_signals():
    assert classify_polarity("endpoint /api discovered") == EvidencePolarity.NEUTRAL.value


def test_polarity_empty_string():
    assert classify_polarity("") == EvidencePolarity.NEUTRAL.value


def test_polarity_mixed_global_negation_with_positive_still_negative():
    """When a clause carries GLOBAL negation ("no vulnerabilities
    found") AND another clause carries positive phrasing, the
    original defensive behaviour applies: NEGATIVE wins. The
    clause-isolation improvement is for SCOPED negation only —
    GLOBAL negation always wins."""
    assert classify_polarity(
        "sql injection observed at /x but no vulnerabilities were "
        "found in the overall scan"
    ) == EvidencePolarity.NEGATIVE.value


def test_polarity_scoped_negation_in_same_clause():
    """A clause that contains only scoped negation is NOT global
    negation. If the rest of the fact carries a positive phrase,
    the overall fact is POSITIVE."""
    assert classify_polarity(
        "endpoint /api/products is benign; the response was sanitized "
        "but the cookie reflected the canary"
    ) == EvidencePolarity.POSITIVE.value


def test_polarity_hypothetical_observation_is_neutral_or_negative():
    """An XSS observation that says "would have been injected"
    (hypothetical) AND "html-encoded" (scoped) carries no proof-grade
    positive evidence — the polarity stays NEUTRAL or NEGATIVE.
    This is the correct defensive classification: hypothetical
    observations are NOT proof."""
    p = classify_polarity(
        "xss canary would have been injected but the page "
        "html-encoded the input entirely"
    )
    assert p in (EvidencePolarity.NEUTRAL.value,
                 EvidencePolarity.NEGATIVE.value), (
        f"hypothetical observation misclassified as {p}"
    )