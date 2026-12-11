"""Describe which sources supported an exposure assessment."""

SOURCES = {
    "hibp": ("Have I Been Pwned", "breach"),
    "dehashed": ("DeHashed", "breach"),
    "shodan": ("Shodan", "network"),
    "crtsh": ("crt.sh", "network"),
    "github": ("GitHub", "social"),
    "google_manual": ("Google (manual)", "social"),
    "hunter": ("Hunter.io", "identity"),
}


def source_result(status: str, reason: str | None = None, count: int | None = None) -> dict:
    return {"status": status, "reason": reason, "findings_count": count}


def summarize_coverage(results: dict, selected_collectors: set[str], *, mode: str = "live") -> dict:
    sources = {}
    for source_id, (name, collector) in SOURCES.items():
        if collector not in selected_collectors:
            result = source_result("not_selected", "collector_not_selected")
        else:
            result = results.get(source_id) or source_result("failed", "status_unavailable")
        sources[source_id] = {"name": name, "collector": collector, **result}

    planned = [
        source for source_id, source in sources.items()
        if source_id != "google_manual" and source["status"] != "not_selected"
    ]
    completed = sum(source["status"] == "checked" for source in planned)
    partial = sum(source["status"] == "partial" for source in planned)
    if not (completed or partial):
        status = "insufficient"
    elif completed == len(planned):
        status = "complete"
    else:
        status = "partial"

    return {
        "mode": mode,
        "status": status,
        "planned_sources": len(planned),
        "completed_sources": completed,
        "partial_sources": partial,
        "sources": sources,
    }
