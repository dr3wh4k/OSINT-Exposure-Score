"""Group observations of the same event without losing their provenance."""

import ipaddress
import json
from datetime import datetime
from hashlib import sha256

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
CONFIDENCE_ORDER = {"unknown": 0, "low": 1, "medium": 2, "high": 3}


def _normalized(value) -> str:
    return " ".join(value.split()).casefold() if isinstance(value, str) else ""


def _fingerprint(value) -> str:
    serialized = json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
    return sha256(serialized.encode("utf-8")).hexdigest()


def _finding_key(finding: dict, target: dict) -> tuple:
    kind = finding.get("type")
    source = _normalized(finding.get("source"))
    raw = finding.get("raw") or {}
    email = _normalized(target.get("email"))
    domain = _normalized(target.get("domain")).rstrip(".")

    if kind in {"breach", "credential_leak"}:
        if source == "haveibeenpwned" and email:
            event = _normalized(raw.get("name"))
            if event:
                return "account_breach", email, event
        if source == "dehashed":
            event = _normalized(raw.get("database"))
            if event and event not in {"unknown", "unknown db", "unknown database"}:
                if email and _normalized(raw.get("account")) == email:
                    return "account_breach", email, event
            record_id = raw.get("record_id")
            if isinstance(record_id, (str, int)) and record_id != "":
                return "dehashed_record", str(record_id)

    if kind in {"github_exposure", "github_config_exposure"}:
        repository = _normalized(raw.get("repo"))
        path = raw.get("file")
        if repository and isinstance(path, str) and path:
            # GitHub repository names are case-insensitive; paths are case-sensitive.
            return "github_file", repository, path

    if kind in {"exposed_service", "cve"}:
        try:
            ip = str(ipaddress.ip_address(raw.get("ip")))
            port = int(raw.get("port"))
        except (ValueError, TypeError):
            pass
        else:
            transport = _normalized(raw.get("transport"))
            if transport and 1 <= port <= 65535:
                if kind == "exposed_service":
                    return "service", ip, transport, port
                cve = _normalized(raw.get("cve"))
                if cve:
                    return "service_cve", ip, transport, port, cve

    if kind in {"subdomain_exposure", "email_exposure", "google_dorks"} and domain:
        return kind, domain
    if kind in {"employee_exposure", "email_indexed"}:
        account = _normalized(raw.get("email"))
        if account:
            return kind, account

    # Without a stable identifier, group only identical observations from the same
    # source. A title alone is insufficient to identify an event.
    payload = (finding.get("title"), finding.get("description"), _source_date(finding), raw)
    return "exact_observation", source, kind, _fingerprint(payload)


def _confidence(finding: dict) -> tuple[str, str]:
    kind = finding.get("type")
    source = _normalized(finding.get("source"))
    raw = finding.get("raw") or {}
    if source == "haveibeenpwned":
        if raw.get("is_verified") is True:
            return "high", "Provider marks the breach as verified."
        if raw.get("is_verified") is False:
            return "low", "Provider marks the breach as unverified."
    if source == "dehashed":
        return "low", "Indexed record without independent verification."
    if source == "shodan":
        if kind == "cve" and raw.get("verified") is not True:
            return "low", "Provider reports a CVE without a verification flag."
        return "medium", "Observation reported by the provider."
    if source == "crt.sh":
        return "high", "Names observed in published certificate records."
    if source == "github":
        return "low", "Search metadata supports the match; impact is unverified."
    if source == "hunter.io":
        value = raw.get("confidence")
        if type(value) in (int, float) and 0 <= value <= 100:
            level = "high" if value >= 85 else "medium" if value >= 60 else "low"
            return level, f"Provider confidence: {value:g}/100."
        return "medium", "Public indexing reported by the provider."
    return "unknown", "No confidence information available."


def _source_date(finding: dict) -> str | None:
    value = finding.get("timestamp")
    if not value and finding.get("type") == "breach":
        value = (finding.get("raw") or {}).get("date")
    if not isinstance(value, str) or not value:
        return None
    try:
        # Keep the precision reported by the source, including date-only values.
        datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
    except ValueError:
        return None
    return value


def deduplicate_findings(findings: list[dict], target: dict, observed_at: str) -> list[dict]:
    groups = {}
    for finding in findings:
        key = _finding_key(finding, target)
        level, reason = _confidence(finding)
        evidence = {
            "source": finding.get("source") or "Unknown source",
            "type": finding.get("type") or "unknown",
            "severity": finding.get("severity") or "info",
            "observed_at": observed_at,
            "source_date": _source_date(finding),
            "confidence": level,
            "confidence_reason": reason,
        }
        groups.setdefault(key, []).append((finding, evidence))

    unique = []
    for key, observations in groups.items():
        representative, _ = max(
            observations,
            key=lambda item: (
                SEVERITY_ORDER.get(item[0].get("severity"), 0),
                CONFIDENCE_ORDER[item[1]["confidence"]],
            ),
        )
        evidence = list({_fingerprint(item): item for _, item in observations}.values())
        confidence = max((item["confidence"] for item in evidence), key=CONFIDENCE_ORDER.__getitem__)
        unique.append({
            **representative,
            "finding_id": _fingerprint(key),
            "types": sorted({item["type"] for item in evidence}),
            "sources": sorted({item["source"] for item in evidence}, key=str.casefold),
            "confidence": confidence,
            "evidence": evidence,
        })

    return sorted(
        unique, key=lambda finding: SEVERITY_ORDER.get(finding.get("severity"), 0), reverse=True
    )
