"""Reproduce the portfolio case offline with the project's scoring and reporters."""

import argparse
from copy import deepcopy
from pathlib import Path

from osint_score.aggregator import Aggregator
from osint_score.coverage import source_result
from osint_score.reporters.html_report import HTMLReporter
from osint_score.reporters.json_report import JSONReporter
from osint_score.scoring.engine import ScoringEngine


TARGET = {"email": "svc-reportes@observatorio.example", "domain": "observatorio.example"}


def synthetic_results() -> dict:
    return {
        "breach": {
            "findings": [
                {
                    "type": "breach",
                    "source": "HaveIBeenPwned",
                    "severity": "critical",
                    "title": "Breach: Nebula Sync",
                    "description": "Simulated verified breach associated with the reporting service account.",
                    "timestamp": "2026-12-08",
                    "raw": {"name": "Nebula Sync", "is_verified": True},
                },
                {
                    "type": "credential_leak",
                    "source": "DeHashed",
                    "severity": "high",
                    "title": "Indexed record: Nebula Sync",
                    "description": "Simulated second observation for the same account and incident.",
                    "raw": {"database": "Nebula Sync", "account": TARGET["email"]},
                },
            ],
            "sources": {
                "hibp": source_result("checked", count=1),
                "dehashed": source_result("checked", count=1),
            },
        },
        "network": {
            "findings": [
                {
                    "type": "subdomain_exposure",
                    "source": "crt.sh",
                    "severity": "info",
                    "title": "Public reporting hostname in certificate records",
                    "description": "The simulated certificate lists informes.observatorio.example.",
                },
            ],
            "sources": {
                "shodan": source_result("checked", count=0),
                "crtsh": source_result("checked", count=1),
            },
        },
        "social": {
            "findings": [
                {
                    "type": "github_config_exposure",
                    "source": "GitHub",
                    "severity": "high",
                    "title": "Configuration filename matched",
                    "description": "Pending analyst review of a simulated filename-based match.",
                    "raw": {"repo": "observatorio/examples", "file": "examples/config.example.yml"},
                },
            ],
            "sources": {
                "github": source_result("checked", count=1),
                "google_manual": source_result("manual"),
            },
        },
        "identity": {
            "findings": [],
            "sources": {"hunter": source_result("skipped", "missing_api_key")},
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=Path("portfolio-reports"))
    output_dir = parser.parse_args().output_dir
    output_dir.mkdir(parents=True, exist_ok=True)

    collected = synthetic_results()
    reviewed = deepcopy(collected)
    # The analyst reviewed the sole GitHub candidate and found a template placeholder.
    reviewed["social"]["findings"].clear()

    for name, results in (("antes", collected), ("revisado", reviewed)):
        aggregated = Aggregator().aggregate(
            results, TARGET, selected_collectors=set(results), mode="demo"
        )
        scored = ScoringEngine().score(aggregated)
        output = output_dir / f"caso-{name}"
        HTMLReporter().save(scored, output.with_suffix(".html"))
        JSONReporter().save(scored, output.with_suffix(".json"))
        coverage = scored["coverage"]
        print(
            f"{name}: {scored['total_score']}/100 {scored['risk_level']}, "
            f"{scored['findings_count']} hallazgos, "
            f"cobertura {coverage['completed_sources']}/{coverage['planned_sources']}"
        )


if __name__ == "__main__":
    main()
