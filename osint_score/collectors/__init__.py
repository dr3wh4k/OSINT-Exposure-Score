"""Base class for all OSINT collectors."""

import asyncio
import os
from abc import ABC, abstractmethod
from collections.abc import Awaitable
from typing import Any

from ..coverage import source_result


class SourceIssue(Exception):
    """Report a safe reason code and any useful observations from a check."""

    def __init__(self, status: str, reason: str, findings: list | None = None):
        super().__init__(reason)
        self.status = status
        self.findings = findings or []


async def _run_check(check: Awaitable[list] | str) -> tuple[list, dict]:
    if isinstance(check, str):
        return [], source_result("skipped", check)
    try:
        findings = await check
    except SourceIssue as issue:
        count = len(issue.findings) if issue.status == "partial" else None
        return issue.findings, source_result(issue.status, str(issue), count)
    except TimeoutError:
        return [], source_result("failed", "timeout")
    except Exception:
        # Exception messages from HTTP clients can contain credential-bearing URLs.
        return [], source_result("failed", "request_error")
    return findings, source_result("checked", count=len(findings))


async def _run_source(checks: dict[str, Awaitable[list] | str]) -> tuple[list, dict]:
    findings = []
    check_results = {}
    for name, check in checks.items():
        observed, check_results[name] = await _run_check(check)
        findings.extend(observed)

    if len(check_results) == 1:
        return findings, next(iter(check_results.values()))

    statuses = {result["status"] for result in check_results.values()}
    # A missing optional input doesn't invalidate another completed check.
    if "partial" in statuses or {"checked", "failed"} <= statuses:
        summary = source_result("partial", "some_checks_incomplete", len(findings))
    elif "failed" in statuses:
        summary = source_result("failed", "checks_failed")
    elif "checked" in statuses:
        summary = source_result("checked", count=len(findings))
    else:
        summary = source_result("skipped", "missing_input")
    return findings, {**summary, "checks": check_results}


class BaseCollector(ABC):
    """
    All collectors inherit from this. Each must implement collect()
    and return a dict with at least a 'findings' list.

    Finding schema:
    {
        "type":        str,   # e.g. "breach", "exposed_port", "leaked_secret"
        "source":      str,   # e.g. "HaveIBeenPwned", "Shodan"
        "severity":    str,   # "critical" | "high" | "medium" | "low" | "info"
        "title":       str,   # Short human-readable label
        "description": str,   # Detail
        "raw":         dict,  # Original API response fragment (optional)
        "timestamp":   str,   # ISO date of the finding, if known
    }
    """

    name: str = "base"

    def __init__(self, target: dict, verbose: bool = False):
        self.target = target
        self.verbose = verbose
        self.api_keys = self._load_keys()

    def _load_keys(self) -> dict:
        """Load API keys from environment variables."""
        return {
            "hibp": os.getenv("HIBP_API_KEY"),
            "shodan": os.getenv("SHODAN_API_KEY"),
            "hunter": os.getenv("HUNTER_API_KEY"),
            "github": os.getenv("GITHUB_TOKEN"),
            "dehashed": os.getenv("DEHASHED_API_KEY"),
        }

    def _log(self, msg: str):
        if self.verbose:
            print(f"    [{self.name}] {msg}")

    def _finding(
        self,
        type_: str,
        source: str,
        severity: str,
        title: str,
        description: str,
        raw: Any = None,
        timestamp: str = None,
    ) -> dict:
        return {
            "type": type_,
            "source": source,
            "severity": severity,
            "title": title,
            "description": description,
            "raw": raw or {},
            "timestamp": timestamp or "",
        }

    async def _collect_sources(self, sources: dict, **meta) -> dict:
        results = await asyncio.gather(*(_run_source(checks) for checks in sources.values()))
        findings = []
        statuses = {}
        for source_id, (observed, status) in zip(sources, results):
            findings.extend(observed)
            statuses[source_id] = status
        return {
            "findings": findings,
            "meta": {**meta, "total": len(findings)},
            "sources": statuses,
        }

    @abstractmethod
    async def collect(self) -> dict:
        """Run the collector and return normalized findings."""
        ...
