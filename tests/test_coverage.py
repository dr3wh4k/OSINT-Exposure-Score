"""Regression tests for source coverage and report output."""

import asyncio
import json
from argparse import Namespace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import IsolatedAsyncioTestCase, TestCase

from osint_score.aggregator import Aggregator
from osint_score.cli import run_scan
from osint_score.collectors import SourceIssue, _run_source
from osint_score.coverage import source_result
from osint_score.reporters.html_report import HTMLReporter
from osint_score.reporters.json_report import JSONReporter
from osint_score.scoring.engine import ScoringEngine


def score(raw, selected):
    aggregated = Aggregator().aggregate(raw, {}, selected_collectors=set(selected))
    return ScoringEngine().score(aggregated)


class CoverageTests(TestCase):
    def test_completed_empty_sources_give_valid_zero_score(self):
        scanned = score(
            {"breach": {"sources": {
                "hibp": source_result("checked", count=0),
                "dehashed": source_result("checked", count=0),
            }}},
            ["breach"],
        )
        self.assertEqual(scanned["total_score"], 0)
        self.assertEqual(scanned["risk_level"], "LOW")
        self.assertEqual(scanned["coverage"]["status"], "complete")
        self.assertEqual(scanned["coverage"]["planned_sources"], 2)
        self.assertEqual(scanned["coverage"]["sources"]["shodan"]["status"], "not_selected")

    def test_missing_and_failed_sources_do_not_give_a_low_rating(self):
        scanned = score(
            {
                "breach": {"sources": {
                    "hibp": source_result("skipped", "missing_api_key"),
                    "dehashed": source_result("failed", "http_429"),
                }},
                "network": {"error": "collector_error"},
                "social": {"sources": {
                    "github": source_result("skipped", "missing_api_key"),
                    "google_manual": source_result("manual", "queries_generated"),
                }},
            },
            ["breach", "network", "social"],
        )
        with TemporaryDirectory() as directory:
            output = Path(directory) / "report.json"
            JSONReporter().save(scanned, output)
            report = json.loads(output.read_text(encoding="utf-8"))
        coverage = report["coverage"]
        self.assertIsNone(report["total_score"])
        self.assertIsNone(report["risk_level"])
        self.assertEqual(coverage["status"], "insufficient")
        self.assertEqual(coverage["planned_sources"], 5)
        self.assertEqual(coverage["completed_sources"], 0)
        self.assertEqual(coverage["sources"]["crtsh"]["reason"], "collector_error")
        self.assertEqual(report["collector_meta"]["network"]["error"], "collector_error")
        self.assertEqual(coverage["sources"]["hibp"]["status"], "skipped")
        self.assertEqual(coverage["sources"]["google_manual"]["status"], "manual")

        html = HTMLReporter()._render(scanned)
        for label in ("Insufficient coverage", "Unavailable", "Manual only", "HTTP 429"):
            self.assertIn(label, html)
        self.assertNotIn('<div class="risk-badge">LOW</div>', html)

    def test_partial_coverage_preserves_points_from_available_findings(self):
        finding = {
            "type": "breach", "severity": "critical",
            "source": "HaveIBeenPwned", "title": "Synthetic incident",
        }
        scanned = score(
            {"breach": {
                "findings": [finding],
                "sources": {
                    "hibp": source_result("partial", "incomplete_response", 1),
                    "dehashed": source_result("skipped", "missing_api_key"),
                },
            }},
            ["breach"],
        )
        self.assertEqual(scanned["coverage"]["status"], "partial")
        self.assertEqual(scanned["coverage"]["partial_sources"], 1)
        self.assertEqual(scanned["total_score"], 17)
        self.assertIn("Partial coverage", HTMLReporter()._render(scanned))

    def test_demo_outputs_have_distinct_paths_and_simulated_coverage(self):
        with TemporaryDirectory() as directory:
            output = Path(directory) / "report"
            asyncio.run(run_scan(Namespace(
                demo=True, weights=None, email=None, format="both", output=str(output),
            )))
            report = json.loads(output.with_suffix(".json").read_text(encoding="utf-8"))
            html = output.with_suffix(".html").read_text(encoding="utf-8")
        self.assertEqual(report["total_score"], 73)
        self.assertEqual(report["coverage"]["mode"], "demo")
        self.assertEqual(report["coverage"]["completed_sources"], 6)
        self.assertIn("Simulated coverage", html)


class SourceCheckTests(IsolatedAsyncioTestCase):
    async def test_source_can_keep_a_successful_empty_check_alongside_failure(self):
        async def no_findings():
            return []

        async def rate_limited():
            raise SourceIssue("failed", "http_429")

        findings, source = await _run_source({"domain": no_findings(), "email": rate_limited()})
        self.assertEqual(findings, [])
        self.assertEqual(source["status"], "partial")
        self.assertEqual(source["checks"]["domain"], source_result("checked", count=0))
        self.assertEqual(source["checks"]["email"], source_result("failed", "http_429"))

    async def test_timeout_and_exception_details_are_reported_safely(self):
        async def timed_out():
            raise TimeoutError

        async def request_failed():
            raise ValueError("https://example.test/?api_key=synthetic-secret")

        _, timed_out_status = await _run_source({"lookup": timed_out()})
        _, failed_status = await _run_source({"lookup": request_failed()})
        self.assertEqual(timed_out_status, source_result("failed", "timeout"))
        self.assertEqual(failed_status, source_result("failed", "request_error"))
