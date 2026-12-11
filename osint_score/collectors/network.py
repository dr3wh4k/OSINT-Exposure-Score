"""
Network Collector
Sources: Shodan, crt.sh
Finds: exposed ports, services, subdomains, SSL certificates
"""

import aiohttp
from . import BaseCollector, SourceIssue


SHODAN_URL = "https://api.shodan.io"
CRTSH_URL = "https://crt.sh"


class NetworkCollector(BaseCollector):
    name = "network"

    async def collect(self) -> dict:
        domain = self.target.get("domain")
        if not domain:
            shodan = crtsh = "missing_domain"
        else:
            shodan = self._check_shodan(domain) if self.api_keys["shodan"] else "missing_api_key"
            crtsh = self._check_crtsh(domain)
        return await self._collect_sources(
            {"shodan": {"host_lookup": shodan}, "crtsh": {"certificates": crtsh}},
            domain=domain,
        )

    async def _check_shodan(self, domain: str) -> list:
        findings = []
        params = {"key": self.api_keys["shodan"]}

        async with aiohttp.ClientSession() as session:
            # DNS resolve to get IPs
            async with session.get(
                f"{SHODAN_URL}/dns/resolve",
                params={**params, "hostnames": domain},
            ) as resp:
                if resp.status != 200:
                    raise SourceIssue("failed", f"http_{resp.status}")
                dns_data = await resp.json()
                ip = dns_data.get(domain)

            if not ip:
                raise SourceIssue("skipped", "domain_not_resolved")

            self._log(f"Shodan: resolved {domain} → {ip}")

            # Host info
            async with session.get(
                f"{SHODAN_URL}/shodan/host/{ip}", params=params
            ) as resp:
                if resp.status == 404:
                    self._log(f"Shodan: no data for {ip}")
                    return []
                if resp.status != 200:
                    raise SourceIssue("failed", f"http_{resp.status}")

                host = await resp.json()
                ports = host.get("ports", [])
                data = host.get("data", [])

                self._log(f"Shodan: {len(ports)} open port(s) on {ip}")

                RISKY_PORTS = {
                    21: ("FTP", "high"),
                    22: ("SSH", "medium"),
                    23: ("Telnet", "critical"),
                    25: ("SMTP", "medium"),
                    80: ("HTTP (unencrypted)", "low"),
                    110: ("POP3", "medium"),
                    143: ("IMAP", "medium"),
                    445: ("SMB", "critical"),
                    1433: ("MSSQL", "critical"),
                    3306: ("MySQL", "critical"),
                    3389: ("RDP", "critical"),
                    5432: ("PostgreSQL", "critical"),
                    5900: ("VNC", "critical"),
                    6379: ("Redis", "critical"),
                    8080: ("HTTP Proxy", "medium"),
                    8443: ("HTTPS Alt", "low"),
                    27017: ("MongoDB", "critical"),
                }

                for svc in data:
                    port = svc.get("port")
                    transport = svc.get("transport", "tcp")
                    product = svc.get("product", "")
                    version = svc.get("version", "")
                    banner = svc.get("data", "")[:200]
                    vulns = svc.get("vulns", {})

                    label, severity = RISKY_PORTS.get(port, (product or "Unknown", "info"))

                    # Elevate severity if CVEs found
                    if vulns:
                        severity = "critical"

                    findings.append(
                        self._finding(
                            type_="exposed_service",
                            source="Shodan",
                            severity=severity,
                            title=f"Open port {port}/{transport} — {label}",
                            description=(
                                f"Service '{product} {version}' exposed on {ip}:{port}. "
                                + (f"Banner: {banner[:100]}" if banner else "")
                                + (f" {len(vulns)} CVE(s) detected." if vulns else "")
                            ),
                            raw={
                                "ip": ip,
                                "port": port,
                                "product": product,
                                "version": version,
                                "vulns": list(vulns.keys()) if vulns else [],
                                "transport": transport,
                            },
                            timestamp=svc.get("timestamp"),
                        )
                    )

                    for cve_id, cve_info in vulns.items():
                        cvss = cve_info.get("cvss", 0)
                        findings.append(
                            self._finding(
                                type_="cve",
                                source="Shodan",
                                severity="critical" if cvss >= 9 else "high",
                                title=f"CVE: {cve_id} on port {port}",
                                description=(
                                    f"{cve_info.get('summary', 'No summary')} "
                                    f"CVSS: {cvss}"
                                ),
                                raw={
                                    "cve": cve_id, "cvss": cvss, "ip": ip, "port": port,
                                    "transport": transport, "verified": cve_info.get("verified"),
                                },
                                timestamp=svc.get("timestamp"),
                            )
                        )

        return findings

    async def _check_crtsh(self, domain: str) -> list:
        findings = []
        params = {"q": f"%.{domain}", "output": "json"}

        async with aiohttp.ClientSession() as session:
            async with session.get(
                CRTSH_URL, params=params, timeout=aiohttp.ClientTimeout(total=15)
            ) as resp:
                if resp.status != 200:
                    raise SourceIssue("failed", f"http_{resp.status}")

                certs = await resp.json(content_type=None)
                self._log(f"crt.sh: {len(certs)} certificate record(s)")

                # Deduplicate subdomains
                seen = set()
                subdomains = []
                for cert in certs:
                    name = cert.get("name_value", "").strip()
                    for sub in name.splitlines():
                        sub = sub.strip().lower().lstrip("*.")
                        if sub and sub not in seen and sub != domain:
                            seen.add(sub)
                            subdomains.append(
                                {
                                    "subdomain": sub,
                                    "issuer": cert.get("issuer_name", ""),
                                    "not_before": cert.get("not_before", ""),
                                    "not_after": cert.get("not_after", ""),
                                }
                            )

                if subdomains:
                    findings.append(
                        self._finding(
                            type_="subdomain_exposure",
                            source="crt.sh",
                            severity="info",
                            title=f"{len(subdomains)} subdomain(s) found via CT logs",
                            description=(
                                f"Certificate Transparency logs reveal {len(subdomains)} "
                                f"subdomains for {domain}. "
                                f"Sample: {', '.join(s['subdomain'] for s in subdomains[:5])}"
                                + (" ..." if len(subdomains) > 5 else "")
                            ),
                            raw={"subdomains": subdomains[:50]},
                        )
                    )

        return findings
