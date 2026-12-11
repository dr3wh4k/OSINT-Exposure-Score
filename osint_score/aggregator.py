"""
Aggregator
Merges findings from all collectors, deduplicates, and builds
a unified result structure ready for the scoring engine.
"""

from datetime import datetime

from .coverage import SOURCES, source_result, summarize_coverage


class Aggregator:
    def aggregate(self, raw: dict, target: dict, *, selected_collectors: set[str] | None = None) -> dict:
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

                # Tag each finding with its collector
                for f in findings:
                    f["collector"] = collector_name

                all_findings.extend(findings)
                if result.get("error"):
                    meta = {**meta, "error": result["error"]}
                    for source_id, (_, collector) in SOURCES.items():
                        if collector == collector_name:
                            source_results[source_id] = source_result("failed", "collector_error")
                collector_meta[collector_name] = meta
                source_results.update(result.get("sources", {}))

        # Deduplicate by (type + source + title)
        seen = set()
        unique_findings = []
        for f in all_findings:
            key = (f.get("type"), f.get("source"), f.get("title", "")[:60])
            if key not in seen:
                seen.add(key)
                unique_findings.append(f)

        # Sort: critical first
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        unique_findings.sort(key=lambda f: severity_order.get(f.get("severity", "info"), 4))

        # Severity counts
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in unique_findings:
            sev = f.get("severity", "info")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        aggregated = {
            "target": target,
            "scan_timestamp": datetime.utcnow().isoformat() + "Z",
            "findings": unique_findings,
            "findings_count": len(unique_findings),
            "severity_counts": severity_counts,
            "collector_meta": collector_meta,
        }
        if selected_collectors is not None:
            aggregated["coverage"] = summarize_coverage(source_results, selected_collectors)
        return aggregated
