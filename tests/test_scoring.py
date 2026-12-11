"""Tests for the scoring engine."""

import pytest
from osint_score.scoring.engine import ScoringEngine
from osint_score.aggregator import Aggregator


def _make_finding(type_, severity, collector="breach"):
    return {
        "type": type_,
        "source": "Test",
        "severity": severity,
        "title": f"Test {type_}",
        "description": "Test finding",
        "collector": collector,
        "raw": {},
    }


def test_score_zero_findings():
    engine = ScoringEngine()
    result = engine.score({
        "findings": [],
        "severity_counts": {},
        "target": {},
        "scan_timestamp": "2024-01-01T00:00:00Z",
        "collector_meta": {},
        "findings_count": 0,
    })
    assert result["total_score"] == 0
    assert result["risk_level"] == "LOW"


def test_score_critical_findings():
    engine = ScoringEngine()
    findings = [
        _make_finding("breach", "critical"),
        _make_finding("credential_leak", "critical"),
        _make_finding("cve", "critical", collector="network"),
    ]
    aggregated = {
        "findings": findings,
        "severity_counts": {"critical": 3},
        "target": {"email": "test@test.com"},
        "scan_timestamp": "2024-01-01T00:00:00Z",
        "collector_meta": {},
        "findings_count": 3,
    }
    result = engine.score(aggregated)
    assert result["total_score"] > 0
    assert result["risk_level"] in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    assert "category_scores" in result
    assert "remediations" in result


def test_risk_levels():
    engine = ScoringEngine()
    assert engine._risk_level(80) == "CRITICAL"
    assert engine._risk_level(60) == "HIGH"
    assert engine._risk_level(35) == "MEDIUM"
    assert engine._risk_level(10) == "LOW"


def test_score_capped_at_100():
    engine = ScoringEngine()
    # Many critical findings
    findings = [_make_finding("breach", "critical") for _ in range(20)]
    aggregated = {
        "findings": findings,
        "severity_counts": {"critical": 20},
        "target": {},
        "scan_timestamp": "2024-01-01T00:00:00Z",
        "collector_meta": {},
        "findings_count": 20,
    }
    result = engine.score(aggregated)
    assert result["total_score"] <= 100


def test_aggregator_deduplicates():
    agg = Aggregator()
    finding = {
        "type": "breach",
        "source": "HIBP",
        "severity": "critical",
        "title": "Breach: LinkedIn",
        "description": "...",
        "raw": {},
    }
    raw = {
        "breach": {"findings": [finding, finding]},  # duplicate
    }
    result = agg.aggregate(raw, {"email": "test@test.com"})
    assert result["findings_count"] == 1


def test_aggregator_sorts_by_severity():
    agg = Aggregator()
    raw = {
        "breach": {
            "findings": [
                {**{"type": "breach", "source": "HIBP", "severity": "low",
                    "title": "Low finding", "description": "", "raw": {}}},
                {**{"type": "breach", "source": "HIBP", "severity": "critical",
                    "title": "Critical finding", "description": "", "raw": {}}},
            ]
        }
    }
    result = agg.aggregate(raw, {})
    assert result["findings"][0]["severity"] == "critical"


def test_remediations_generated():
    engine = ScoringEngine()
    findings = [
        {**_make_finding("breach", "critical"), "points": 30},
        {**_make_finding("exposed_service", "high", "network"), "points": 18},
    ]
    aggregated = {
        "findings": findings,
        "severity_counts": {"critical": 1, "high": 1},
        "target": {},
        "scan_timestamp": "2024-01-01T00:00:00Z",
        "collector_meta": {},
        "findings_count": 2,
    }
    result = engine.score(aggregated)
    types = [r["type"] for r in result["remediations"]]
    assert "breach" in types
    assert "exposed_service" in types
