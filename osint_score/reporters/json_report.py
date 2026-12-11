"""JSON Reporter — saves scored results to a JSON file."""

import json
from pathlib import Path


class JSONReporter:
    def save(self, scored: dict, output_path: str):
        path = Path(output_path)
        # Remove raw API blobs to keep JSON clean; keep summaries
        clean = self._strip_raw(scored)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(clean, f, indent=2, ensure_ascii=False, default=str)

    def _strip_raw(self, data: dict) -> dict:
        """Remove verbose 'raw' fields from findings for cleaner output."""
        import copy
        clean = copy.deepcopy(data)
        for f in clean.get("scored_findings", []):
            f.pop("raw", None)
        for f in clean.get("findings", []):
            f.pop("raw", None)
        return clean
