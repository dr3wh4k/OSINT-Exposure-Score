"""
Scoring Engine
Reads weights.yaml and converts aggregated findings into a
weighted exposure score (0–100) with per-category breakdown.
"""

import os
from pathlib import Path

try:
    import yaml
except ImportError:
    yaml = None


DEFAULT_WEIGHTS_PATH = Path(__file__).parent / "weights.yaml"

DEFAULT_CONFIG = {
    "severity_base": {"critical": 30, "high": 18, "medium": 10, "low": 4, "info": 1},
    "type_multipliers": {
        "breach": 1.4, "credential_leak": 1.5, "cve": 1.3,
        "exposed_service": 1.0, "github_exposure": 1.2,
        "github_config_exposure": 1.1, "subdomain_exposure": 0.5,
        "email_exposure": 0.7, "employee_exposure": 0.8,
        "email_indexed": 0.4, "google_dorks": 0.2,
    },
    "category_weights": {"breach": 0.40, "network": 0.25, "social": 0.20, "identity": 0.15},
    "category_caps": {"breach": 100, "network": 100, "social": 100, "identity": 100},
    "risk_levels": {"critical": 75, "high": 50, "medium": 25, "low": 0},
}


class ScoringEngine:
    def __init__(self, weights_path: str = None):
        self.config = self._load_config(weights_path)

    def _load_config(self, path) -> dict:
        target = Path(path) if path else DEFAULT_WEIGHTS_PATH
        if target.exists() and yaml:
            with open(target) as f:
                return yaml.safe_load(f)
        return DEFAULT_CONFIG

    def score(self, aggregated: dict) -> dict:
        """
        Takes aggregated result dict, returns it enriched with:
        - total_score (int 0-100, or None when coverage is insufficient)
        - risk_level  (str, or None when coverage is insufficient)
        - category_scores (dict)
        - scored_findings (list with per-finding points)
        """
        findings = aggregated.get("findings", [])
        cfg = self.config

        # Group findings by collector/category
        by_category: dict[str, list] = {}
        for f in findings:
            cat = f.get("collector", "unknown")
            by_category.setdefault(cat, []).append(f)

        category_scores = {}
        scored_findings = []

        for cat, cat_findings in by_category.items():
            cat_raw = 0.0
            for f in cat_findings:
                sev = f.get("severity", "info")
                ftype = f.get("type", "")
                base = cfg["severity_base"].get(sev, 1)
                mult = cfg["type_multipliers"].get(ftype, 1.0)
                points = base * mult
                f["points"] = round(points, 1)
                cat_raw += points
                scored_findings.append(f)

            cap = cfg["category_caps"].get(cat, 100)
            capped = min(cat_raw, cap)
            category_scores[cat] = round(capped, 1)

        # Weighted total
        cat_weights = cfg["category_weights"]
        total = 0.0
        for cat, raw_score in category_scores.items():
            weight = cat_weights.get(cat, 0.1)
            total += raw_score * weight

        total_score = min(100, round(total))
        risk_level = self._risk_level(total_score)
        if aggregated.get("coverage", {}).get("status") == "insufficient":
            total_score = risk_level = None

        # Build remediation advice
        remediations = self._remediations(scored_findings)

        return {
            **aggregated,
            "total_score": total_score,
            "risk_level": risk_level,
            "category_scores": category_scores,
            "scored_findings": scored_findings,
            "remediations": remediations,
        }

    def _risk_level(self, score: int) -> str:
        thresholds = self.config.get("risk_levels", DEFAULT_CONFIG["risk_levels"])
        if score >= thresholds.get("critical", 75):
            return "CRITICAL"
        elif score >= thresholds.get("high", 50):
            return "HIGH"
        elif score >= thresholds.get("medium", 25):
            return "MEDIUM"
        else:
            return "LOW"

    def _remediations(self, findings: list) -> list:
        """Generate actionable remediation steps based on finding types."""
        types_found = {
            kind for finding in findings for kind in finding.get("types", [finding.get("type")])
        }
        remediations = []

        REMED = {
            "breach": (
                "critical",
                "Rotate all passwords found in breach data immediately. "
                "Enable MFA on all accounts. Use a password manager.",
            ),
            "credential_leak": (
                "critical",
                "Credentials were found in a data dump. Change them now and check for reuse across services.",
            ),
            "cve": (
                "critical",
                "Patch exposed services with known CVEs. Consider WAF or IP allowlisting.",
            ),
            "exposed_service": (
                "high",
                "Restrict exposed ports via firewall rules. Disable unnecessary services. "
                "Never expose databases (MySQL, Redis, MongoDB) to the public internet.",
            ),
            "github_exposure": (
                "high",
                "Audit public GitHub repos for secrets. Use git-secrets or truffleHog. "
                "Rotate any exposed tokens or API keys immediately.",
            ),
            "github_config_exposure": (
                "high",
                "Move config files with credentials out of version control. "
                "Add .env to .gitignore and use environment variables.",
            ),
            "subdomain_exposure": (
                "medium",
                "Audit all subdomains. Remove unused ones to reduce attack surface. "
                "Check for subdomain takeover vulnerabilities.",
            ),
            "email_exposure": (
                "medium",
                "Use email aliases for public-facing addresses. "
                "Train employees on phishing awareness.",
            ),
            "employee_exposure": (
                "medium",
                "Reduce public employee information. Use role-based email aliases. "
                "Implement phishing simulation training.",
            ),
        }

        added = set()
        for t in types_found:
            if t in REMED and t not in added:
                sev, advice = REMED[t]
                remediations.append({"severity": sev, "type": t, "advice": advice})
                added.add(t)

        sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        remediations.sort(key=lambda r: (sev_order.get(r["severity"], 4), r["type"]))
        return remediations
