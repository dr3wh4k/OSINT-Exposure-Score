"""
Aggregator
Merges findings from all collectors, deduplicates, and builds
a unified result structure ready for the scoring engine.
"""

from datetime import datetime, timezone

from .coverage import SOURCES, source_result, summarize_coverage
from .evidence import deduplicate_findings


class Aggregator:
    def aggregate(
        self,
        raw: dict,
        target: dict,
        *,
        selected_collectors: set[str] | None = None,
        mode: str = "live",
    ) -> dict:
        """
        raw: { "breach": {...}, "network": {...}, "social": {...}, "identity": {...} }
        Returns a normalized dict with all findings merged and deduplicated.
        """
        all_findings = []
        collector_meta = {}
        source_results = {}

        for collector_name, result in raw.items():
            if isinstance(result, dict):
                findings = result.get("findings", [])
                meta = result.get("meta", {})

                all_findings.extend({**finding, "collector": collector_name} for finding in findings)
                if result.get("error"):
                    meta = {**meta, "error": result["error"]}
                    for source_id, (_, collector) in SOURCES.items():
                        if collector == collector_name:
                            source_results[source_id] = source_result("failed", "collector_error")
                collector_meta[collector_name] = meta
                source_results.update(result.get("sources", {}))

        scan_timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        unique_findings = deduplicate_findings(all_findings, target, scan_timestamp)

        # Severity counts
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in unique_findings:
            sev = f.get("severity", "info")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        aggregated = {
            "target": target,
            "scan_timestamp": scan_timestamp,
            "findings": unique_findings,
            "findings_count": len(unique_findings),
            "severity_counts": severity_counts,
            "collector_meta": collector_meta,
        }
        if selected_collectors is not None:
            aggregated["coverage"] = summarize_coverage(source_results, selected_collectors, mode=mode)
        return aggregated
