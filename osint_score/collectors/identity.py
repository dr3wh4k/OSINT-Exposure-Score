"""
Identity Collector
Sources: Hunter.io
Finds: exposed email addresses, employee data, email pattern for a domain
"""

import aiohttp
from . import BaseCollector, SourceIssue


HUNTER_URL = "https://api.hunter.io/v2"


class IdentityCollector(BaseCollector):
    name = "identity"

    async def collect(self) -> dict:
        domain = self.target.get("domain")
        email = self.target.get("email")
        if not self.api_keys["hunter"]:
            checks = {"lookup": "missing_api_key"}
        else:
            checks = {
                "domain": self._hunter_domain(domain) if domain else "missing_domain",
                "email": self._hunter_verify(email) if email else "missing_email",
            }
        return await self._collect_sources({"hunter": checks}, domain=domain, email=email)

    async def _hunter_domain(self, domain: str) -> list:
        findings = []
        params = {
            "domain": domain,
            "api_key": self.api_keys["hunter"],
            "limit": 10,
        }

        async with aiohttp.ClientSession() as session:
            async with session.get(
                f"{HUNTER_URL}/domain-search", params=params,
                timeout=aiohttp.ClientTimeout(total=15)
            ) as resp:
                if resp.status != 200:
                    raise SourceIssue("failed", f"http_{resp.status}")

                data = await resp.json()
                d = data.get("data", {})
                emails = d.get("emails", [])
                pattern = d.get("pattern")
                organization = d.get("organization", domain)
                total_emails = d.get("total", 0)

                self._log(f"Hunter: {total_emails} email(s) indexed for {domain}")

                if total_emails > 0:
                    findings.append(
                        self._finding(
                            type_="email_exposure",
                            source="Hunter.io",
                            severity="medium" if total_emails < 10 else "high",
                            title=f"{total_emails} email(s) indexed for {domain}",
                            description=(
                                f"Hunter.io has {total_emails} publicly indexed email(s) "
                                f"for '{organization}'. "
                                + (f"Email pattern detected: {pattern}@{domain}. " if pattern else "")
                                + "This enables targeted phishing and social engineering."
                            ),
                            raw={
                                "domain": domain,
                                "organization": organization,
                                "pattern": pattern,
                                "total": total_emails,
                                "sample_emails": [e.get("value") for e in emails[:5]],
                            },
                        )
                    )

                for emp in emails[:5]:
                    emp_email = emp.get("value", "")
                    position = emp.get("position", "")
                    linkedin = emp.get("linkedin", "")
                    confidence = emp.get("confidence")

                    if position and any(
                        kw in position.lower()
                        for kw in ["cto", "ceo", "ciso", "engineer", "developer", "admin", "it "]
                    ):
                        findings.append(
                            self._finding(
                                type_="employee_exposure",
                                source="Hunter.io",
                                severity="medium",
                                title=f"Employee exposed: {emp_email}",
                                description=(
                                    f"Employee '{emp_email}' with role '{position}' is publicly indexed. "
                                    + (f"LinkedIn: {linkedin}" if linkedin else "")
                                    + (f" Confidence: {confidence}%" if confidence is not None else "")
                                ),
                                raw={
                                    "email": emp_email,
                                    "position": position,
                                    "linkedin": linkedin,
                                    "confidence": confidence,
                                },
                            )
                        )

        return findings

    async def _hunter_verify(self, email: str) -> list:
        findings = []
        params = {"email": email, "api_key": self.api_keys["hunter"]}

        async with aiohttp.ClientSession() as session:
            async with session.get(
                f"{HUNTER_URL}/email-verifier", params=params,
                timeout=aiohttp.ClientTimeout(total=15)
            ) as resp:
                if resp.status != 200:
                    raise SourceIssue("failed", f"http_{resp.status}")

                data = await resp.json()
                d = data.get("data", {})
                status = d.get("status")
                score = d.get("score", 0)
                disposable = d.get("disposable", False)
                sources = d.get("sources", [])

                self._log(f"Hunter verify {email}: status={status}, score={score}")

                if sources:
                    findings.append(
                        self._finding(
                            type_="email_indexed",
                            source="Hunter.io",
                            severity="low",
                            title=f"Email found in {len(sources)} public source(s)",
                            description=(
                                f"Email '{email}' appears in {len(sources)} indexed sources. "
                                f"Verification score: {score}/100. "
                                + ("Uses disposable email provider." if disposable else "")
                            ),
                            raw={
                                "email": email,
                                "status": status,
                                "score": score,
                                "disposable": disposable,
                                "sources": [s.get("uri") for s in sources[:5]],
                            },
                        )
                    )

        return findings
