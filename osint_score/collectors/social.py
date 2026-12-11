"""
Social Collector
Sources: GitHub Search API, Google Dorks (via scraping)
Finds: leaked secrets in repos, exposed code, indexed sensitive files
"""

import asyncio
import re
import aiohttp
from . import BaseCollector, SourceIssue
from ..coverage import source_result


GITHUB_API = "https://api.github.com"

# Patterns that suggest secrets in code
SECRET_PATTERNS = [
    (r"(?i)(api[_-]?key|apikey)\s*[=:]\s*['\"]?([A-Za-z0-9_\-]{16,})", "API Key", "critical"),
    (r"(?i)(secret|token)\s*[=:]\s*['\"]?([A-Za-z0-9_\-]{16,})", "Secret/Token", "critical"),
    (r"(?i)(password|passwd|pwd)\s*[=:]\s*['\"]?([^\s'\"]{6,})", "Password", "critical"),
    (r"(?i)(aws_access_key_id)\s*[=:]\s*([A-Z0-9]{20})", "AWS Access Key", "critical"),
    (r"AKIA[0-9A-Z]{16}", "AWS Access Key ID", "critical"),
    (r"(?i)(private.key|-----BEGIN (RSA|EC|DSA) PRIVATE KEY)", "Private Key", "critical"),
    (r"(?i)(bearer\s+[A-Za-z0-9\-._~+/]{20,})", "Bearer Token", "high"),
    (r"(?i)(smtp|mail).*password", "SMTP Password", "high"),
    (r"ghp_[A-Za-z0-9]{36}", "GitHub PAT", "critical"),
    (r"sk-[A-Za-z0-9]{48}", "OpenAI API Key", "critical"),
]

DORK_TEMPLATES = [
    'site:{domain} ext:env OR ext:cfg OR ext:conf -site:github.com',
    'site:{domain} inurl:admin OR inurl:login OR inurl:dashboard',
    'site:{domain} filetype:sql OR filetype:db',
    '"@{domain}" password OR credentials',
]


class SocialCollector(BaseCollector):
    name = "social"

    async def collect(self) -> dict:
        email = self.target.get("email")
        domain = self.target.get("domain")
        if self.api_keys["github"]:
            github = {
                "email": self._github_email_search(email) if email else "missing_email",
                "domain": self._github_domain_search(domain) if domain else "missing_domain",
            }
        else:
            github = {"code_search": "missing_api_key"}

        result = await self._collect_sources({"github": github}, email=email, domain=domain)
        # Query suggestions are analyst aids; no Google request is made.
        if domain:
            result["findings"].extend(await self._generate_dorks(domain))
        result["sources"]["google_manual"] = (
            source_result("manual", "queries_generated") if domain
            else source_result("skipped", "missing_domain")
        )
        result["meta"]["total"] = len(result["findings"])
        return result

    async def _github_email_search(self, email: str) -> list:
        findings = []
        headers = {"Accept": "application/vnd.github.v3+json"}
        if self.api_keys["github"]:
            headers["Authorization"] = f"token {self.api_keys['github']}"

        queries = [
            f'"{email}"',
            f'"{email}" password',
            f'"{email}" secret OR token OR key',
        ]

        failure = None
        successful = False
        try:
            async with aiohttp.ClientSession() as session:
                for query in queries:
                    await asyncio.sleep(0.5)  # be kind to GitHub rate limits
                    params = {"q": query, "per_page": 10, "sort": "indexed"}
                    async with session.get(
                        f"{GITHUB_API}/search/code",
                        headers=headers,
                        params=params,
                        timeout=aiohttp.ClientTimeout(total=15),
                    ) as resp:
                        if resp.status != 200:
                            failure = f"http_{resp.status}"
                            if resp.status in (403, 429):
                                break
                            continue

                        data = await resp.json()
                        successful = True
                        if data.get("incomplete_results"):
                            failure = "incomplete_response"
                        items = data.get("items", [])
                        self._log(f"GitHub code search '{query[:30]}': {len(items)} result(s)")

                        for item in items[:5]:
                            repo = item.get("repository", {})
                            file_url = item.get("html_url", "")
                            path = item.get("path", "")

                            # Try to fetch file content and scan for secrets
                            content_findings = []
                            raw_url = item.get("git_url", "").replace(
                                "api.github.com/repos", "raw.githubusercontent.com"
                            ).replace("/git/blobs/", "/")

                            severity = "medium"
                            description = f"Email found in '{repo.get('full_name')}' at path '{path}'."

                            for pattern, label, sev in SECRET_PATTERNS:
                                if re.search(pattern, path + " " + item.get("name", "")):
                                    severity = sev
                                    content_findings.append(label)

                            findings.append(
                                self._finding(
                                    type_="github_exposure",
                                    source="GitHub",
                                    severity=severity,
                                    title=f"Email in GitHub: {repo.get('full_name', '')}",
                                    description=description
                                    + (
                                        f" Possible secrets: {', '.join(content_findings)}."
                                        if content_findings
                                        else ""
                                    ),
                                    raw={
                                        "repo": repo.get("full_name"),
                                        "file": path,
                                        "url": file_url,
                                        "is_private": repo.get("private", False),
                                    },
                                )
                            )
        except TimeoutError:
            failure = "timeout"
        except Exception:
            failure = "request_error"

        if failure:
            raise SourceIssue("partial" if successful else "failed", failure, findings)
        return findings

    async def _github_domain_search(self, domain: str) -> list:
        findings = []
        headers = {"Accept": "application/vnd.github.v3+json"}
        if self.api_keys["github"]:
            headers["Authorization"] = f"token {self.api_keys['github']}"

        # Search for .env files mentioning the domain
        queries = [
            f'"{domain}" filename:.env',
            f'"{domain}" filename:config.yml OR filename:config.json',
            f'"{domain}" db_password OR database_url OR db_host',
        ]

        failure = None
        successful = False
        try:
            async with aiohttp.ClientSession() as session:
                for query in queries:
                    await asyncio.sleep(0.5)
                    params = {"q": query, "per_page": 5}
                    async with session.get(
                        f"{GITHUB_API}/search/code",
                        headers=headers,
                        params=params,
                        timeout=aiohttp.ClientTimeout(total=15),
                    ) as resp:
                        if resp.status != 200:
                            failure = f"http_{resp.status}"
                            if resp.status in (403, 429):
                                break
                            continue

                        data = await resp.json()
                        successful = True
                        if data.get("incomplete_results"):
                            failure = "incomplete_response"
                        items = data.get("items", [])
                        self._log(f"GitHub domain search: {len(items)} result(s) for '{query[:40]}'")

                        for item in items[:3]:
                            repo = item.get("repository", {})
                            path = item.get("path", "")
                            file_url = item.get("html_url", "")

                            is_sensitive = any(
                                ext in path.lower()
                                for ext in [".env", "config", "secret", "credential", "password"]
                            )

                            findings.append(
                                self._finding(
                                    type_="github_config_exposure",
                                    source="GitHub",
                                    severity="high" if is_sensitive else "medium",
                                    title=f"Domain in config file: {repo.get('full_name', '')}",
                                    description=(
                                        f"Domain '{domain}' found in '{path}' of repo "
                                        f"'{repo.get('full_name')}'. "
                                        + ("File may contain sensitive configuration." if is_sensitive else "")
                                    ),
                                    raw={
                                        "repo": repo.get("full_name"),
                                        "file": path,
                                        "url": file_url,
                                    },
                                )
                            )
        except TimeoutError:
            failure = "timeout"
        except Exception:
            failure = "request_error"

        if failure:
            raise SourceIssue("partial" if successful else "failed", failure, findings)
        return findings

    async def _generate_dorks(self, domain: str) -> list:
        """
        We don't scrape Google (ToS violation) — instead we generate the dork
        queries so the analyst can run them manually or via a Google CSE API key.
        """
        dorks = [t.replace("{domain}", domain) for t in DORK_TEMPLATES]

        if not dorks:
            return []

        return [
            self._finding(
                type_="google_dorks",
                source="Google Dorks (manual)",
                severity="info",
                title=f"{len(dorks)} Google dork queries generated",
                description=(
                    "These dork queries can reveal indexed sensitive files. "
                    "Run them manually in Google or via Google Custom Search API."
                ),
                raw={"dorks": dorks},
            )
        ]
