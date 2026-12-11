"""Regression tests for event identity, scoring and report provenance."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from osint_score.aggregator import Aggregator
from osint_score.demo import get_demo_results
from osint_score.reporters.html_report import HTMLReporter
from osint_score.reporters.json_report import JSONReporter
from osint_score.scoring.engine import ScoringEngine


def finding(kind, source, raw, *, severity="high", title="Example", date=None):
    return {
        "type": kind, "source": source, "raw": raw, "severity": severity, "title": title,
        "timestamp": date,
    }


def aggregate(collector, findings):
    target = {"email": "analyst@example.com", "domain": "example.com"}
    return Aggregator().aggregate({collector: {"findings": findings}}, target)


class EvidenceTests(TestCase):
    def test_same_account_and_named_breach_counts_once_across_sources(self):
        hibp = finding("breach", "HaveIBeenPwned", {"name": "Example", "is_verified": True},
                       severity="critical", date="2024-01-03")
        dehashed = finding("credential_leak", "DeHashed",
                           {"database": " EXAMPLE ", "account": "Analyst@example.com"})
        report = ScoringEngine().score(aggregate("breach", [hibp, dehashed, hibp]))
        self.assertEqual(report["findings_count"], 1)
        self.assertEqual(report["total_score"], 17)
        event, = report["scored_findings"]
        self.assertEqual(event["points"], 42)
        self.assertEqual(event["confidence"], "high")
        self.assertEqual(event["sources"], ["DeHashed", "HaveIBeenPwned"])
        self.assertEqual([item["source_date"] for item in event["evidence"]], ["2024-01-03", None])
        self.assertEqual([item["confidence"] for item in event["evidence"]], ["high", "low"])
        self.assertTrue(all(item["observed_at"] == report["scan_timestamp"] for item in event["evidence"]))
        self.assertEqual({item["type"] for item in report["remediations"]}, {"breach", "credential_leak"})

    def test_unmatched_account_and_other_breach_remain_independent(self):
        hibp = finding("breach", "HaveIBeenPwned", {"name": "Example"})
        other_breach = finding("breach", "HaveIBeenPwned", {"name": "Example 2025"})
        no_account = finding("credential_leak", "DeHashed", {"database": "example", "record_id": "42"})
        other_account = finding("credential_leak", "DeHashed",
                                {"database": "example", "account": "other@example.com"})
        report = aggregate("breach", [hibp, other_breach, no_account, no_account, other_account])
        self.assertEqual(report["findings_count"], 4)

    def test_github_deduplicates_paths_across_queries_and_keeps_distinct_files(self):
        repo = "example/" + "a" * 100
        same_email_result = finding("github_exposure", "GitHub", {"repo": repo, "file": "config.yml"})
        same_domain_result = finding("github_config_exposure", "GitHub",
                                     {"repo": repo.upper(), "file": "config.yml"})
        different_file = finding("github_config_exposure", "GitHub", {"repo": repo, "file": "Config.yml"})
        report = ScoringEngine().score(aggregate("social", [same_email_result, same_domain_result, different_file]))
        self.assertEqual(report["findings_count"], 2)
        first = report["scored_findings"][0]
        self.assertEqual(len(first["evidence"]), 2)
        self.assertAlmostEqual(sum(item["points"] for item in report["scored_findings"]), 41.4)
        later = aggregate("social", [{**same_email_result, "title": "New title"}])
        self.assertEqual(first["finding_id"], later["findings"][0]["finding_id"])

    def test_cve_identity_includes_endpoint_and_retains_source_dates(self):
        raw = {"ip": "2001:0db8::1", "port": 443, "transport": "tcp", "cve": "CVE-2000-0001"}
        first = finding("cve", "Shodan", raw, date="2024-04-04T12:00:00Z")
        repeated = finding("cve", "Shodan", {**raw, "ip": "2001:db8::1"}, date="2024-04-05")
        other_port = finding("cve", "Shodan", {**raw, "port": 8443})
        other_protocol = finding("cve", "Shodan", {**raw, "transport": "udp"})
        other_host = finding("cve", "Shodan", {**raw, "ip": "2001:db8::2"})
        other_cve = finding("cve", "Shodan", {**raw, "cve": "CVE-2000-0002"})
        report = aggregate("network", [first, repeated, other_port, other_protocol, other_host, other_cve])
        self.assertEqual(report["findings_count"], 5)
        self.assertEqual([item["source_date"] for item in report["findings"][0]["evidence"]],
                         ["2024-04-04T12:00:00Z", "2024-04-05"])

    def test_legacy_observations_with_same_title_are_only_merged_if_identical(self):
        first = finding("breach", "Legacy", {"reference": "first"}, date="2024-01-01")
        second = finding("breach", "Legacy", {"reference": "second"}, date="2024-01-01")
        same_payload_other_date = {**first, "timestamp": "2024-02-01"}
        report = aggregate("breach", [first, second, first, same_payload_other_date])
        self.assertEqual(report["findings_count"], 3)
        self.assertEqual(report["findings"][0]["confidence"], "unknown")

    def test_evidence_survives_json_redaction_and_is_escaped_in_html(self):
        item = finding("unknown", "<b>source</b>", {"private_field": "<b>payload</b>"},
                       title="<b>title</b>", date="not a date")
        report = ScoringEngine().score(aggregate("network", [item]))
        with TemporaryDirectory() as directory:
            output = Path(directory) / "report.json"
            JSONReporter().save(report, output)
            serialized = json.loads(output.read_text(encoding="utf-8"))
        saved, = serialized["scored_findings"]
        self.assertNotIn("raw", saved)
        self.assertEqual(saved["evidence"][0]["source"], "<b>source</b>")
        self.assertIsNone(saved["evidence"][0]["source_date"])
        html = HTMLReporter()._render(report)
        for label in ("Observed at (UTC)", "Date from source", "&lt;b&gt;source&lt;/b&gt;",
                      "&lt;b&gt;payload&lt;/b&gt;"):
            self.assertIn(label, html)
        self.assertNotIn("<b>title</b>", html)

    def test_demo_has_two_sources_for_one_scored_event(self):
        report = ScoringEngine().score(get_demo_results())
        corroborated = [item for item in report["scored_findings"] if len(item["sources"]) > 1]
        self.assertEqual(len(corroborated), 1)
        self.assertEqual(corroborated[0]["sources"], ["DeHashed", "HaveIBeenPwned"])
        self.assertEqual(report["coverage"]["sources"]["dehashed"]["findings_count"], 2)
        self.assertEqual(report["findings_count"], 12)
        self.assertEqual(report["total_score"], 73)
