#!/usr/bin/env python3
"""
OSINT Exposure Score - CLI
Scan a target and get a weighted exposure score across multiple OSINT sources.
"""

import argparse
import asyncio
import sys
from pathlib import Path
from datetime import datetime

from .aggregator import Aggregator
from .scoring.engine import ScoringEngine
from .reporters.json_report import JSONReporter
from .reporters.html_report import HTMLReporter


BANNER = r"""
  ___  ____  ___ _   _ _____   ____
 / _ \/ ___|_ _| \ | |_   _| / ___|  ___ ___  _ __ ___
| | | \___ \| ||  \| | | |   \___ \ / __/ _ \| '__/ _ \
| |_| |___) | || |\  | | |    ___) | (_| (_) | | |  __/
 \___/|____/___|_| \_| |_|   |____/ \___\___/|_|  \___|

  OSINT Exposure Score  |  github.com/youruser/osint-exposure-score
"""


def parse_args():
    parser = argparse.ArgumentParser(
        description="Calculate OSINT exposure score for a target",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  osint-score --email john@example.com
  osint-score --email john@example.com --domain example.com --output report.html
  osint-score --demo                        # Run with mock data (no API keys needed)
  osint-score --email j@x.com --format json --output result.json
        """,
    )
    parser.add_argument("--email", help="Target email address")
    parser.add_argument("--domain", help="Target domain (optional)")
    parser.add_argument("--name", help="Target full name (optional)")
    parser.add_argument(
        "--format",
        choices=["html", "json", "both"],
        default="html",
        help="Output format (default: html)",
    )
    parser.add_argument(
        "--output", default=None, help="Output file path (auto-named if omitted)"
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run with mock data — no API keys required",
    )
    parser.add_argument(
        "--collectors",
        nargs="+",
        choices=["breach", "network", "social", "identity"],
        default=["breach", "network", "social", "identity"],
        help="Which collectors to run",
    )
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    parser.add_argument(
        "--weights",
        default=None,
        help="Path to custom weights.yaml file",
    )
    return parser.parse_args()


async def run_scan(args):
    print(BANNER)

    if args.demo:
        print("  [DEMO MODE] Using mock data — no API keys required\n")
        from .demo import get_demo_results
        results = get_demo_results()
    else:
        if not args.email:
            print("[!] --email is required (or use --demo for a test run)")
            sys.exit(1)

        target = {
            "email": args.email,
            "domain": args.domain or (args.email.split("@")[1] if args.email else None),
            "name": args.name,
        }

        print(f"  Target : {args.email}")
        if args.domain:
            print(f"  Domain : {args.domain}")
        if args.name:
            print(f"  Name   : {args.name}")
        print()

        from .collectors.breach import BreachCollector
        from .collectors.network import NetworkCollector
        from .collectors.social import SocialCollector
        from .collectors.identity import IdentityCollector

        collector_map = {
            "breach": BreachCollector,
            "network": NetworkCollector,
            "social": SocialCollector,
            "identity": IdentityCollector,
        }

        selected = dict.fromkeys(args.collectors)
        active_collectors = [
            collector_map[c](target, verbose=args.verbose)
            for c in selected
        ]

        print("  Running collectors...")
        tasks = [c.collect() for c in active_collectors]
        collector_results = await asyncio.gather(*tasks, return_exceptions=True)

        raw = {}
        for col, res in zip(selected, collector_results):
            if isinstance(res, Exception):
                print(f"  [!] Collector '{col}' failed")
                raw[col] = {"error": "collector_error", "findings": []}
            else:
                raw[col] = res
                count = len(res.get("findings", []))
                print(f"  [+] {col:<12} → {count} finding(s)")

        aggregator = Aggregator()
        results = aggregator.aggregate(raw, target, selected_collectors=set(selected))

    print()
    engine = ScoringEngine(weights_path=args.weights)
    scored = engine.score(results)

    score = scored["total_score"]
    level = scored["risk_level"]
    coverage = scored["coverage"]
    if score is None:
        print("  Observed Exposure: unavailable (insufficient coverage)")
    else:
        print(f"  Observed Exposure: {score}/100  [{level}]")
        print(f"  {_score_bar(score)}")
    print(
        f"  Source coverage: {coverage['status']} "
        f"({coverage['completed_sources']}/{coverage['planned_sources']} completed, "
        f"{coverage['partial_sources']} partial)"
        + (" [simulated]" if coverage["mode"] == "demo" else "")
    )
    print()

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    target_slug = (args.email or "demo").replace("@", "_").replace(".", "_")

    if args.format in ("html", "both"):
        out = args.output or f"osint_{target_slug}_{timestamp}.html"
        if args.format == "both":
            out = str(Path(out).with_suffix(".html"))
        HTMLReporter().save(scored, out)
        print(f"  HTML report → {out}")

    if args.format in ("json", "both"):
        out = args.output or f"osint_{target_slug}_{timestamp}.json"
        if args.format == "both":
            out = str(Path(out).with_suffix(".json"))
        JSONReporter().save(scored, out)
        print(f"  JSON report → {out}")

    print()


def _score_bar(score: int) -> str:
    filled = score // 5
    bar = "█" * filled + "░" * (20 - filled)
    if score >= 75:
        return f"[{bar}] CRITICAL"
    elif score >= 50:
        return f"[{bar}] HIGH"
    elif score >= 25:
        return f"[{bar}] MEDIUM"
    else:
        return f"[{bar}] LOW"


def main():
    args = parse_args()
    asyncio.run(run_scan(args))


if __name__ == "__main__":
    main()
