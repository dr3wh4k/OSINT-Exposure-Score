"""
Breach Collector
Sources: Have I Been Pwned (HIBP), DeHashed
Finds: email breaches, password leaks, credential dumps
"""

import aiohttp
from . import BaseCollector, SourceIssue


HIBP_URL = "https://haveibeenpwned.com/api/v3"
DEHASHED_URL = "https://api.dehashed.com/search"

SEVERITY_MAP = {
    "Passwords": "critical",
    "Passwords (reversible)": "critical",
    "Password hints": "high",
    "Email addresses": "medium",
    "Phone numbers": "medium",
    "Physical addresses": "medium",
    "Credit cards": "critical",
    "Social media profiles": "low",
    "Usernames": "low",
    "IP addresses": "medium",
    "Dates of birth": "medium",
    "Government IDs": "critical",
    "Financial data": "critical",
    "Health records": "critical",
}


class BreachCollector(BaseCollector):
    name = "breach"

    async def collect(self) -> dict:
        email = self.target.get("email")
        sources = {}
        for source_id, check in (("hibp", self._check_hibp), ("dehashed", self._check_dehashed)):
            if not email:
                request = "missing_email"
            elif not self.api_keys[source_id]:
                request = "missing_api_key"
            else:
                request = check(email)
            sources[source_id] = {"breaches": request}
        result = await self._collect_sources(sources, email=email)
        result["meta"]["total_breaches"] = len(result["findings"])
        return result

    async def _check_hibp(self, email: str) -> list:
        findings = []
        headers = {
            "hibp-api-key": self.api_keys["hibp"],
            "user-agent": "osint-exposure-score/0.1",
        }
        url = f"{HIBP_URL}/breachedaccount/{email}?truncateResponse=false"

        async with aiohttp.ClientSession() as session:
            async with session.get(url, headers=headers) as resp:
                if resp.status == 404:
                    self._log(f"HIBP: no breaches found for {email}")
                    return []
                if resp.status != 200:
                    raise SourceIssue("failed", f"http_{resp.status}")

                breaches = await resp.json()
                self._log(f"HIBP: {len(breaches)} breach(es) found")

                for breach in breaches:
                    data_classes = breach.get("DataClasses", [])
                    max_severity = _max_severity(data_classes)
                    has_passwords = any(
                        "password" in dc.lower() for dc in data_classes
                    )

                    findings.append(
                        self._finding(
                            type_="breach",
                            source="HaveIBeenPwned",
                            severity=max_severity,
                            title=f"Breach: {breach['Name']}",
                            description=(
                                f"Account found in '{breach['Title']}' breach "
                                f"({breach.get('BreachDate', 'unknown date')}). "
                                f"Exposed data: {', '.join(data_classes)}. "
                                + ("Password likely compromised." if has_passwords else "")
                            ),
                            raw={
                                "name": breach["Name"],
                                "date": breach.get("BreachDate"),
                                "pwn_count": breach.get("PwnCount"),
                                "data_classes": data_classes,
                                "is_verified": breach.get("IsVerified"),
                            },
                            timestamp=breach.get("BreachDate"),
                        )
                    )
        return findings

    async def _check_dehashed(self, email: str) -> list:
        findings = []
        # DeHashed uses HTTP Basic Auth with email:api_key
        import base64
        creds = base64.b64encode(
            f"user@example.com:{self.api_keys['dehashed']}".encode()
        ).decode()
        headers = {
            "Authorization": f"Basic {creds}",
            "Accept": "application/json",
        }
        params = {"query": email, "size": 10}

        async with aiohttp.ClientSession() as session:
            async with session.get(
                DEHASHED_URL, headers=headers, params=params
            ) as resp:
                if resp.status != 200:
                    raise SourceIssue("failed", f"http_{resp.status}")
                data = await resp.json()
                entries = data.get("entries") or []
                self._log(f"DeHashed: {len(entries)} record(s)")

                for entry in entries:
                    has_password = bool(entry.get("password") or entry.get("hashed_password"))
                    entry_email = entry.get("email")
                    matching_email = (
                        isinstance(entry_email, str) and entry_email.strip().casefold() == email.casefold()
                    )
                    findings.append(
                        self._finding(
                            type_="credential_leak",
                            source="DeHashed",
                            severity="critical" if has_password else "high",
                            title=f"Credential leak: {entry.get('database_name', 'unknown DB')}",
                            description=(
                                f"Record found in '{entry.get('database_name')}'. "
                                + (f"Password exposed." if has_password else "")
                                + (f" Username: {entry.get('username')}" if entry.get("username") else "")
                            ),
                            raw={
                                "database": entry.get("database_name"),
                                "record_id": entry.get("id"),
                                "account": email if matching_email else None,
                                "username": entry.get("username"),
                                "has_password": has_password,
                                "ip_address": entry.get("ip_address"),
                            },
                        )
                    )
        return findings


def _max_severity(data_classes: list) -> str:
    severities = [SEVERITY_MAP.get(dc, "low") for dc in data_classes]
    order = ["critical", "high", "medium", "low", "info"]
    for level in order:
        if level in severities:
            return level
    return "low"
