"""
Demo module — returns realistic mock findings so anyone can
run `osint-score --demo` without any API keys.
"""

from datetime import datetime

from .coverage import source_result, summarize_coverage


def get_demo_results() -> dict:
    findings = [
        {
            "type": "breach",
            "source": "HaveIBeenPwned",
            "severity": "critical",
            "title": "Breach: LinkedIn (2016)",
            "description": "Account found in 'LinkedIn' breach (2016-05-17). Exposed data: Email addresses, Passwords. Password likely compromised.",
            "collector": "breach",
            "points": 42.0,
            "raw": {
                "name": "LinkedIn",
                "date": "2016-05-17",
                "pwn_count": 164611595,
                "data_classes": ["Email addresses", "Passwords"],
                "is_verified": True,
            },
            "timestamp": "2016-05-17",
        },
        {
            "type": "breach",
            "source": "HaveIBeenPwned",
            "severity": "critical",
            "title": "Breach: Adobe (2013)",
            "description": "Account found in 'Adobe' breach (2013-10-04). Exposed data: Email addresses, Password hints, Usernames.",
            "collector": "breach",
            "points": 35.0,
            "raw": {
                "name": "Adobe",
                "date": "2013-10-04",
                "pwn_count": 152445165,
                "data_classes": ["Email addresses", "Password hints", "Usernames"],
                "is_verified": True,
            },
            "timestamp": "2013-10-04",
        },
        {
            "type": "credential_leak",
            "source": "DeHashed",
            "severity": "critical",
            "title": "Credential leak: combo_list_2022",
            "description": "Record found in 'combo_list_2022'. Password exposed. Username: demo_user",
            "collector": "breach",
            "points": 45.0,
            "raw": {
                "database": "combo_list_2022",
                "username": "demo_user",
                "has_password": True,
            },
        },
        {
            "type": "exposed_service",
            "source": "Shodan",
            "severity": "critical",
            "title": "Open port 3306/tcp — MySQL",
            "description": "Service 'MySQL 8.0.27' exposed on 203.0.113.42:3306. Database exposed to public internet.",
            "collector": "network",
            "points": 30.0,
            "raw": {"ip": "203.0.113.42", "port": 3306, "product": "MySQL", "version": "8.0.27", "vulns": []},
        },
        {
            "type": "cve",
            "source": "Shodan",
            "severity": "critical",
            "title": "CVE: CVE-2021-44228 on port 8080",
            "description": "Log4Shell vulnerability detected on exposed service. CVSS: 10.0",
            "collector": "network",
            "points": 39.0,
            "raw": {"cve": "CVE-2021-44228", "cvss": 10.0, "port": 8080},
        },
        {
            "type": "exposed_service",
            "source": "Shodan",
            "severity": "high",
            "title": "Open port 22/tcp — SSH",
            "description": "SSH service exposed on 203.0.113.42:22. OpenSSH 7.4.",
            "collector": "network",
            "points": 18.0,
            "raw": {"ip": "203.0.113.42", "port": 22, "product": "OpenSSH", "version": "7.4"},
        },
        {
            "type": "subdomain_exposure",
            "source": "crt.sh",
            "severity": "info",
            "title": "14 subdomain(s) found via CT logs",
            "description": "Certificate Transparency logs reveal 14 subdomains. Sample: api.example.com, staging.example.com, dev.example.com, admin.example.com, mail.example.com ...",
            "collector": "network",
            "points": 0.5,
            "raw": {
                "subdomains": [
                    {"subdomain": "api.example.com"},
                    {"subdomain": "staging.example.com"},
                    {"subdomain": "dev.example.com"},
                    {"subdomain": "admin.example.com"},
                    {"subdomain": "mail.example.com"},
                ]
            },
        },
        {
            "type": "github_exposure",
            "source": "GitHub",
            "severity": "high",
            "title": "Email in GitHub: acmecorp/backend-api",
            "description": "Email found in 'acmecorp/backend-api' at path 'config/database.yml'. Possible secrets: API Key.",
            "collector": "social",
            "points": 21.6,
            "raw": {
                "repo": "acmecorp/backend-api",
                "file": "config/database.yml",
                "url": "https://github.com/acmecorp/backend-api/blob/main/config/database.yml",
                "is_private": False,
            },
        },
        {
            "type": "github_config_exposure",
            "source": "GitHub",
            "severity": "high",
            "title": "Domain in config file: demo-org/infra-scripts",
            "description": "Domain 'example.com' found in '.env.example' of repo 'demo-org/infra-scripts'. File may contain sensitive configuration.",
            "collector": "social",
            "points": 19.8,
            "raw": {
                "repo": "demo-org/infra-scripts",
                "file": ".env.example",
                "url": "https://github.com/demo-org/infra-scripts/blob/main/.env.example",
            },
        },
        {
            "type": "google_dorks",
            "source": "Google Dorks (manual)",
            "severity": "info",
            "title": "4 Google dork queries generated",
            "description": "These dork queries can reveal indexed sensitive files. Run them manually in Google or via Google Custom Search API.",
            "collector": "social",
            "points": 0.2,
            "raw": {
                "dorks": [
                    "site:example.com ext:env OR ext:cfg OR ext:conf -site:github.com",
                    "site:example.com inurl:admin OR inurl:login OR inurl:dashboard",
                    "site:example.com filetype:sql OR filetype:db",
                    '"@example.com" password OR credentials',
                ]
            },
        },
        {
            "type": "email_exposure",
            "source": "Hunter.io",
            "severity": "high",
            "title": "47 email(s) indexed for example.com",
            "description": "Hunter.io has 47 publicly indexed emails for 'Example Corp'. Email pattern detected: {first}@example.com. This enables targeted phishing and social engineering.",
            "collector": "identity",
            "points": 12.6,
            "raw": {
                "domain": "example.com",
                "organization": "Example Corp",
                "pattern": "{first}",
                "total": 47,
                "sample_emails": ["alice@example.com", "bob@example.com", "info@example.com"],
            },
        },
        {
            "type": "employee_exposure",
            "source": "Hunter.io",
            "severity": "medium",
            "title": "Employee exposed: alice@example.com",
            "description": "Employee 'alice@example.com' with role 'CTO' is publicly indexed. LinkedIn: linkedin.com/in/alice-example Confidence: 95%",
            "collector": "identity",
            "points": 8.0,
            "raw": {
                "email": "alice@example.com",
                "position": "CTO",
                "linkedin": "linkedin.com/in/alice-example",
                "confidence": 95,
            },
        },
    ]

    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev = f.get("severity", "info")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    aggregated = {
        "target": {
            "email": "demo@example.com",
            "domain": "example.com",
            "name": "Demo User",
        },
        "scan_timestamp": datetime.utcnow().isoformat() + "Z",
        "findings": findings,
        "findings_count": len(findings),
        "severity_counts": severity_counts,
        "collector_meta": {
            "breach": {"email": "demo@example.com", "total_breaches": 3},
            "network": {"domain": "example.com", "total": 4},
            "social": {"email": "demo@example.com", "domain": "example.com", "total": 3},
            "identity": {"domain": "example.com", "email": "demo@example.com", "total": 2},
        },
    }

    source_names = {
        "hibp": "HaveIBeenPwned",
        "dehashed": "DeHashed",
        "shodan": "Shodan",
        "crtsh": "crt.sh",
        "github": "GitHub",
        "hunter": "Hunter.io",
    }
    sources = {
        source_id: source_result("checked", count=sum(f["source"] == name for f in findings))
        for source_id, name in source_names.items()
    }
    sources["google_manual"] = source_result("manual", "queries_generated")
    aggregated["coverage"] = summarize_coverage(sources, set(aggregated["collector_meta"]), mode="demo")
    return aggregated
