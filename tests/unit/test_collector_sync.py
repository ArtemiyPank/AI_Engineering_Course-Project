"""Unit tests for collector.sync — content-hash determinism, both input types.

These tests do not require a DB or Redis — only the pure function ``compute_content_hash``.
"""
from __future__ import annotations

import json
from datetime import UTC, datetime


# ---------------------------------------------------------------------------
# compute_content_hash — determinism and independence from key order
# ---------------------------------------------------------------------------
def test_compute_content_hash_is_deterministic_for_identical_payload() -> None:
    """The same payload -> the same hash on every call."""
    from libs.common.collector.sync import compute_content_hash

    payload = {
        "id": "GHSA-aaaa-bbbb-0001",
        "modified": "2024-05-01T10:00:00Z",
        "summary": "test",
        "aliases": ["CVE-2024-0001"],
    }

    h1 = compute_content_hash(payload)
    h2 = compute_content_hash(payload)
    assert h1 == h2
    # sha256 hex has a fixed length of 64.
    assert len(h1) == 64
    assert all(c in "0123456789abcdef" for c in h1)


def test_compute_content_hash_differs_for_different_payload() -> None:
    """Different data -> different hash."""
    from libs.common.collector.sync import compute_content_hash

    p1 = {"id": "GHSA-aaaa-bbbb-0001", "summary": "alpha"}
    p2 = {"id": "GHSA-aaaa-bbbb-0001", "summary": "beta"}
    assert compute_content_hash(p1) != compute_content_hash(p2)


def test_compute_content_hash_is_key_order_independent() -> None:
    """Dict key order must not affect the hash (canonical JSON)."""
    from libs.common.collector.sync import compute_content_hash

    p1 = {"id": "GHSA-x", "summary": "s", "aliases": ["CVE-1"]}
    p2 = {"aliases": ["CVE-1"], "summary": "s", "id": "GHSA-x"}
    assert compute_content_hash(p1) == compute_content_hash(p2)


def test_compute_content_hash_is_key_order_independent_for_nested_dicts() -> None:
    """Canonicalization must also sort keys in nested objects."""
    from libs.common.collector.sync import compute_content_hash

    p1 = {"id": "x", "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-79"]}}
    p2 = {
        "database_specific": {"cwe_ids": ["CWE-79"], "severity": "HIGH"},
        "id": "x",
    }
    assert compute_content_hash(p1) == compute_content_hash(p2)


def test_compute_content_hash_accepts_pydantic_model() -> None:
    """compute_content_hash accepts both a dict and an OsvVulnerability."""
    from libs.common.collector.sync import compute_content_hash
    from libs.common.schemas.osv import OsvVulnerability

    payload = {
        "id": "GHSA-pydantic-0001",
        "modified": "2024-05-01T10:00:00Z",
        "summary": "from pydantic",
    }
    vuln = OsvVulnerability.model_validate_json(json.dumps(payload))

    h_dict = compute_content_hash(vuln.model_dump(mode="json"))
    h_model = compute_content_hash(vuln)
    # The hash of the model must match the hash of its serialized dump.
    assert h_dict == h_model


def test_compute_content_hash_handles_datetime_via_default_str() -> None:
    """datetime values are serialized via default=str — the hash is computed without errors."""
    from libs.common.collector.sync import compute_content_hash

    payload = {
        "id": "GHSA-dt-0001",
        "modified": datetime(2024, 5, 1, 10, 0, 0, tzinfo=UTC),
    }
    h = compute_content_hash(payload)
    assert len(h) == 64
