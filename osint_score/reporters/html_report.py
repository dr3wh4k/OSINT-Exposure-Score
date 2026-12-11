"""HTML Reporter — generates a self-contained interactive HTML report."""

import json
from html import escape
from pathlib import Path
from datetime import datetime, timezone


COVERAGE_LABELS = {
    "complete": "Complete for selected sources",
    "partial": "Partial coverage",
    "insufficient": "Insufficient coverage",
}
SOURCE_LABELS = {
    "checked": "Checked",
    "partial": "Partially checked",
    "skipped": "Skipped",
    "failed": "Failed",
    "manual": "Manual only",
    "not_selected": "Not selected",
}
REASON_LABELS = {
    "missing_api_key": "API key or token missing",
    "missing_email": "Email missing",
    "missing_domain": "Domain missing",
    "missing_input": "Required input missing",
    "domain_not_resolved": "Domain could not be resolved",
    "timeout": "Request timed out",
    "request_error": "Request or response processing failed",
    "incomplete_response": "Source returned an incomplete response",
    "checks_failed": "See individual checks",
    "some_checks_incomplete": "See individual checks",
    "collector_error": "Collector failed",
    "status_unavailable": "Source returned no status",
    "collector_not_selected": "Collector omitted from scan",
    "queries_generated": "Suggested queries only",
}


SEV_COLOR = {
    "critical": "#EF4444",
    "high":     "#F97316",
    "medium":   "#EAB308",
    "low":      "#22C55E",
    "info":     "#6B7280",
}

class HTMLReporter:
    def save(self, scored: dict, output_path: str):
        html = self._render(scored)
        Path(output_path).write_text(html, encoding="utf-8")

    def _render(self, s: dict) -> str:
        score = s.get("total_score", 0)
        level = s.get("risk_level", "LOW")
        target = s.get("target", {})
        findings = s.get("scored_findings", s.get("findings", []))
        remediations = s.get("remediations", [])
        category_scores = s.get("category_scores", {})
        severity_counts = s.get("severity_counts", {})
        timestamp = s.get("scan_timestamp") or datetime.now(timezone.utc).isoformat()

        coverage = s.get("coverage")
        coverage_html = self._render_coverage(coverage) if coverage else ""
        score_display = "Unavailable" if score is None else str(score)
        score_label = "Observed exposure" if score is None else "Observed exposure / 100"
        level_badge = f'<div class="risk-badge">{escape(level)}</div>' if level else ""
        score_color = (
            "#94A3B8" if score is None
            else "#EF4444" if score >= 75
            else "#F97316" if score >= 50
            else "#EAB308" if score >= 25
            else "#22C55E"
        )

        target_display = escape(target.get("email") or target.get("domain") or "Unknown Target")

        findings_html = self._render_findings(findings)
        remediations_html = self._render_remediations(remediations)
        if coverage and coverage["status"] != "complete" and not remediations:
            remediations_html = (
                '<p class="remed-text">No remediation suggested from the available observations.</p>'
            )
        category_bars_html = self._render_category_bars(category_scores)
        sev_chart_data = json.dumps([
            severity_counts.get("critical", 0),
            severity_counts.get("high", 0),
            severity_counts.get("medium", 0),
            severity_counts.get("low", 0),
            severity_counts.get("info", 0),
        ])

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>OSINT Exposure Score — {target_display}</title>
<style>
  :root {{
    --bg: #0F172A;
    --surface: #1E293B;
    --surface2: #273449;
    --border: #334155;
    --text: #F1F5F9;
    --text-muted: #94A3B8;
    --accent: {score_color};
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ background: var(--bg); color: var(--text); font-family: 'Inter', system-ui, sans-serif; min-height: 100vh; }}
  .header {{ background: linear-gradient(135deg, #0F172A 0%, #1e3a5f 100%); border-bottom: 1px solid var(--border); padding: 2rem; }}
  .header-inner {{ max-width: 1100px; margin: 0 auto; display: flex; align-items: center; gap: 2rem; flex-wrap: wrap; }}
  .logo {{ font-size: 1.1rem; font-weight: 700; color: #38BDF8; letter-spacing: 0.05em; }}
  .logo span {{ color: var(--text-muted); font-weight: 400; }}
  .target-label {{ font-size: 0.85rem; color: var(--text-muted); margin-top: 0.25rem; }}
  .score-ring {{ text-align: center; min-width: 130px; }}
  .score-ring svg {{ display: block; margin: 0 auto; }}
  .score-num {{ font-size: 2.4rem; font-weight: 800; color: {score_color}; line-height: 1; margin-top: 0.4rem; }}
  .score-label {{ font-size: 0.75rem; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.1em; }}
  .risk-badge {{ display: inline-block; padding: 0.35rem 1rem; border-radius: 999px; font-size: 0.85rem; font-weight: 700;
                 background: {score_color}22; color: {score_color}; border: 1px solid {score_color}55; margin-top: 0.5rem; }}
  .main {{ max-width: 1100px; margin: 2rem auto; padding: 0 1.5rem; }}
  .grid2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 1.5rem; margin-bottom: 2rem; }}
  @media (max-width: 640px) {{ .grid2 {{ grid-template-columns: 1fr; }} }}
  .card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 1.5rem; }}
  .coverage {{ margin-bottom: 1.5rem; }}
  .coverage p {{ margin-bottom: 0.75rem; color: var(--text-muted); }}
  .coverage-table {{ overflow-x: auto; }}
  .coverage table {{ width: 100%; border-collapse: collapse; text-align: left; font-size: 0.85rem; }}
  .coverage th, .coverage td {{ border-bottom: 1px solid var(--border); padding: 0.5rem; vertical-align: top; }}
  .coverage td small {{ display: block; color: var(--text-muted); }}
  .coverage td ul {{ padding-left: 1.25rem; }}
  .card-title {{ font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.1em; color: var(--text-muted); margin-bottom: 1rem; }}
  .sev-row {{ display: flex; align-items: center; gap: 0.75rem; margin-bottom: 0.6rem; }}
  .sev-dot {{ width: 10px; height: 10px; border-radius: 50%; flex-shrink: 0; }}
  .sev-name {{ font-size: 0.85rem; min-width: 60px; text-transform: capitalize; }}
  .sev-bar-wrap {{ flex: 1; background: var(--surface2); border-radius: 4px; height: 8px; overflow: hidden; }}
  .sev-bar {{ height: 100%; border-radius: 4px; transition: width 0.8s ease; }}
  .sev-count {{ font-size: 0.85rem; font-weight: 600; min-width: 20px; text-align: right; }}
  .cat-row {{ margin-bottom: 1rem; }}
  .cat-header {{ display: flex; justify-content: space-between; margin-bottom: 0.35rem; font-size: 0.85rem; }}
  .cat-bar-wrap {{ background: var(--surface2); border-radius: 4px; height: 10px; overflow: hidden; }}
  .cat-bar {{ height: 100%; border-radius: 4px; background: linear-gradient(90deg, #38BDF8, #818CF8); transition: width 0.8s ease; }}
  .section-title {{ font-size: 1rem; font-weight: 600; margin-bottom: 1rem; display: flex; align-items: center; gap: 0.5rem; }}
  .badge-count {{ background: var(--surface2); border-radius: 999px; padding: 0.1rem 0.6rem; font-size: 0.75rem; color: var(--text-muted); }}
  .finding {{ border: 1px solid var(--border); border-radius: 10px; margin-bottom: 0.75rem; overflow: hidden; }}
  .finding-header {{ padding: 0.9rem 1.1rem; display: flex; align-items: center; gap: 0.75rem; cursor: pointer; user-select: none; }}
  .finding-header:hover {{ background: var(--surface2); }}
  .sev-pill {{ font-size: 0.7rem; font-weight: 700; padding: 0.2rem 0.6rem; border-radius: 6px; text-transform: uppercase; flex-shrink: 0; }}
  .finding-title {{ flex: 1; font-size: 0.9rem; }}
  .finding-source {{ font-size: 0.75rem; color: var(--text-muted); max-width: 22ch; }}
  .finding-source small {{ display: block; }}
  .evidence {{ margin-top: 0.75rem; overflow-x: auto; }}
  .evidence table {{ width: 100%; text-align: left; border-collapse: collapse; }}
  .evidence th, .evidence td {{ padding: 0.3rem; border-bottom: 1px solid var(--border); vertical-align: top; }}
  .evidence small {{ display: block; }}
  @media (max-width: 640px) {{
    .finding-header {{ flex-wrap: wrap; }}
    .finding-title {{ flex-basis: 65%; }}
    .finding-source {{ max-width: none; flex: 1; }}
  }}
  .finding-pts {{ font-size: 0.75rem; color: var(--text-muted); flex-shrink: 0; background: var(--surface2); padding: 0.15rem 0.5rem; border-radius: 6px; }}
  .finding-body {{ padding: 0.9rem 1.1rem; border-top: 1px solid var(--border); background: #0F172A; font-size: 0.85rem; color: var(--text-muted); line-height: 1.6; display: none; }}
  .finding.open .finding-body {{ display: block; }}
  .chevron {{ transition: transform 0.2s; color: var(--text-muted); font-size: 0.75rem; }}
  .finding.open .chevron {{ transform: rotate(180deg); }}
  .remed {{ border-left: 3px solid; padding: 0.9rem 1.1rem; border-radius: 0 8px 8px 0; background: var(--surface); margin-bottom: 0.75rem; }}
  .remed-title {{ font-size: 0.85rem; font-weight: 600; margin-bottom: 0.3rem; text-transform: capitalize; }}
  .remed-text {{ font-size: 0.85rem; color: var(--text-muted); line-height: 1.6; }}
  .footer {{ text-align: center; padding: 2rem; font-size: 0.8rem; color: var(--text-muted); border-top: 1px solid var(--border); margin-top: 3rem; }}
  .filter-bar {{ display: flex; gap: 0.5rem; flex-wrap: wrap; margin-bottom: 1rem; }}
  .filter-btn {{ padding: 0.3rem 0.85rem; border-radius: 999px; font-size: 0.78rem; border: 1px solid var(--border);
                 background: transparent; color: var(--text-muted); cursor: pointer; transition: all 0.15s; }}
  .filter-btn:hover, .filter-btn.active {{ background: var(--surface2); color: var(--text); border-color: #94A3B8; }}
  .tabs {{ display: flex; gap: 0; border-bottom: 1px solid var(--border); margin-bottom: 2rem; }}
  .tab {{ padding: 0.75rem 1.25rem; font-size: 0.9rem; cursor: pointer; color: var(--text-muted); border-bottom: 2px solid transparent; transition: all 0.15s; }}
  .tab.active {{ color: var(--text); border-bottom-color: #38BDF8; }}
  .tab-content {{ display: none; }}
  .tab-content.active {{ display: block; }}
</style>
</head>
<body>

<div class="header">
  <div class="header-inner">
    <div style="flex:1">
      <div class="logo">OSINT <span>Exposure Score</span></div>
      <div style="font-size:1.3rem; font-weight:700; margin-top:0.4rem;">{target_display}</div>
      <div class="target-label">Scanned {escape(timestamp[:10])} · {len(findings)} finding(s)</div>
    </div>
    <div class="score-ring">
      <div class="score-num">{score_display}</div>
      <div class="score-label">{score_label}</div>
      {level_badge}
    </div>
  </div>
</div>

<div class="main">
  {coverage_html}

  <div class="grid2">
    <div class="card">
      <div class="card-title">Findings by Severity</div>
      {self._sev_bars(severity_counts)}
    </div>
    <div class="card">
      <div class="card-title">Category Scores</div>
      {category_bars_html}
    </div>
  </div>

  <div class="tabs">
    <div class="tab active" onclick="switchTab('findings', this)">Findings</div>
    <div class="tab" onclick="switchTab('remediations', this)">Remediation</div>
  </div>

  <div id="tab-findings" class="tab-content active">
    <div class="filter-bar">
      <button class="filter-btn active" onclick="filterFindings('all', this)">All ({len(findings)})</button>
      {"".join(self._filter_btns(severity_counts))}
    </div>
    {findings_html}
  </div>

  <div id="tab-remediations" class="tab-content">
    {remediations_html}
  </div>

</div>

<div class="footer">
  Generated by <strong>osint-exposure-score</strong> · github.com/youruser/osint-exposure-score<br>
  For authorized security assessments only. Not for use on targets without permission.
</div>

<script>
function switchTab(name, el) {{
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.tab-content').forEach(t => t.classList.remove('active'));
  el.classList.add('active');
  document.getElementById('tab-' + name).classList.add('active');
}}

function toggleFinding(el) {{
  el.closest('.finding').classList.toggle('open');
}}

function filterFindings(sev, btn) {{
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('.finding').forEach(f => {{
    if (sev === 'all' || f.dataset.sev === sev) {{
      f.style.display = '';
    }} else {{
      f.style.display = 'none';
    }}
  }});
}}

// Animate bars on load
window.addEventListener('load', () => {{
  document.querySelectorAll('[data-width]').forEach(el => {{
    el.style.width = el.dataset.width + '%';
  }});
}});
</script>
</body>
</html>"""

    def _sev_bars(self, counts: dict) -> str:
        total = max(sum(counts.values()), 1)
        html = ""
        for sev in ["critical", "high", "medium", "low", "info"]:
            n = counts.get(sev, 0)
            pct = round(n / total * 100)
            color = SEV_COLOR[sev]
            html += f"""
            <div class="sev-row">
              <div class="sev-dot" style="background:{color}"></div>
              <div class="sev-name">{sev}</div>
              <div class="sev-bar-wrap">
                <div class="sev-bar" style="background:{color}; width:0%" data-width="{pct}"></div>
              </div>
              <div class="sev-count" style="color:{color}">{n}</div>
            </div>"""
        return html

    def _render_category_bars(self, category_scores: dict) -> str:
        html = ""
        for cat, score in sorted(category_scores.items(), key=lambda x: -x[1]):
            pct = min(100, round(score))
            html += f"""
            <div class="cat-row">
              <div class="cat-header">
                <span style="text-transform:capitalize">{cat}</span>
                <span style="color:var(--text-muted)">{score:.0f} pts</span>
              </div>
              <div class="cat-bar-wrap">
                <div class="cat-bar" style="width:0%" data-width="{pct}"></div>
              </div>
            </div>"""
        if not category_scores:
            html = '<div style="color:var(--text-muted);font-size:0.85rem">No data</div>'
        return html

    def _render_coverage(self, coverage: dict) -> str:
        status = coverage["status"]
        label = COVERAGE_LABELS[status]
        if coverage["mode"] == "demo":
            label = f"Simulated coverage · {label}"
        if status == "insufficient":
            explanation = "An exposure score requires usable data from at least one source."
        elif status == "partial":
            explanation = "The score reflects the available observations. Check the gaps before drawing conclusions."
        else:
            explanation = "Coverage describes the checks performed against the selected sources."

        rows = []
        for source in coverage["sources"].values():
            name = escape(source["name"])
            source_status = SOURCE_LABELS[source["status"]]
            count = source["findings_count"]
            count_display = "—" if count is None else str(count)
            reason = self._coverage_reason(source["reason"])
            checks = []
            for name_of_check, check in source.get("checks", {}).items():
                check_status = SOURCE_LABELS[check["status"]]
                check_reason = self._coverage_reason(check["reason"])
                detail = f" · {check_reason}" if check_reason else ""
                checks.append(f"<li>{escape(name_of_check.title())}: {check_status}{detail}</li>")
            details = f"<ul>{''.join(checks)}</ul>" if checks else ""
            reason_html = f"<small>{reason}</small>" if reason else ""
            rows.append(
                f'<tr><th scope="row">{name}</th><td>{source_status}{reason_html}{details}</td>'
                f"<td>{count_display}</td></tr>"
            )

        return f"""
  <section class="card coverage" aria-labelledby="coverage-title">
    <h2 class="section-title" id="coverage-title">Source coverage</h2>
    <p><strong>{label}</strong> · {coverage["completed_sources"]}/{coverage["planned_sources"]}
       automated sources completed · {coverage["partial_sources"]} partial</p>
    <p>{explanation}</p>
    <div class="coverage-table">
      <table>
        <thead><tr><th scope="col">Source</th><th scope="col">Status</th>
          <th scope="col">Findings</th></tr></thead>
        <tbody>{"".join(rows)}</tbody>
      </table>
    </div>
  </section>"""

    @staticmethod
    def _coverage_reason(reason: str | None) -> str:
        if not reason:
            return ""
        if reason.startswith("http_") and reason[5:].isdigit():
            return f"HTTP {reason[5:]}"
        return escape(REASON_LABELS.get(reason, reason))

    @staticmethod
    def _render_evidence(evidence: list[dict]) -> str:
        if not evidence:
            return ""
        rows = []
        for observation in evidence:
            source = escape(observation["source"])
            kind = escape(observation["type"].replace("_", " "))
            severity = escape(observation["severity"].capitalize())
            observed = escape(observation["observed_at"])
            date = escape(observation["source_date"] or "—")
            confidence = escape(observation["confidence"].capitalize())
            reason = escape(observation["confidence_reason"])
            rows.append(
                f'<tr><th scope="row">{source}<small>{kind} · {severity}</small></th>'
                f"<td>{observed}</td><td>{date}</td>"
                f"<td>{confidence}<small>{reason}</small></td></tr>"
            )
        return f"""
                <div class="evidence">
                  <table>
                    <caption>Evidence</caption>
                    <thead><tr><th scope="col">Source</th><th scope="col">Observed at (UTC)</th>
                      <th scope="col">Date from source</th><th scope="col">Confidence</th></tr></thead>
                    <tbody>{"".join(rows)}</tbody>
                  </table>
                </div>"""

    def _render_findings(self, findings: list) -> str:
        if not findings:
            return '<div style="color:var(--text-muted);text-align:center;padding:2rem">No findings</div>'
        html = ""
        for f in findings:
            sev = escape(f.get("severity", "info"))
            color = SEV_COLOR.get(sev, "#6B7280")
            title = escape(f.get("title", ""))
            desc = escape(f.get("description", ""))
            source = escape(", ".join(f.get("sources", [f.get("source", "")])))
            confidence = f.get("confidence")
            confidence_html = (
                f"<small>Confidence: {escape(confidence.capitalize())}</small>" if confidence else ""
            )
            evidence_html = self._render_evidence(f.get("evidence", []))
            pts = f.get("points", 0)
            ftype = f.get("type", "")
            raw = f.get("raw", {})
            raw_html = ""
            if raw:
                raw_str = escape(json.dumps(raw, indent=2, default=str))
                raw_html = f'<pre style="margin-top:0.75rem;font-size:0.75rem;background:#0a0f1a;padding:0.75rem;border-radius:6px;overflow:auto;color:#94A3B8">{raw_str}</pre>'

            dorks_html = ""
            if ftype == "google_dorks" and isinstance(raw.get("dorks"), list):
                dorks_html = "<div style='margin-top:0.75rem'><div style='font-size:0.8rem;color:#94A3B8;margin-bottom:0.5rem'>Run these in Google:</div>"
                for d in raw["dorks"]:
                    dorks_html += f'<div style="font-family:monospace;font-size:0.78rem;background:#0a0f1a;padding:0.4rem 0.7rem;border-radius:4px;margin-bottom:0.35rem;color:#38BDF8">{escape(d)}</div>'
                dorks_html += "</div>"

            html += f"""
            <div class="finding" data-sev="{sev}">
              <div class="finding-header" onclick="toggleFinding(this)">
                <div class="sev-pill" style="background:{color}22;color:{color};border:1px solid {color}55">{sev}</div>
                <div class="finding-title">{title}</div>
                <div class="finding-source">{source}{confidence_html}</div>
                <div class="finding-pts">+{pts:.0f}pts</div>
                <div class="chevron">▼</div>
              </div>
              <div class="finding-body">
                {desc}
                {evidence_html}
                {dorks_html}
                {raw_html}
              </div>
            </div>"""
        return html

    def _render_remediations(self, remediations: list) -> str:
        if not remediations:
            return '<div style="color:var(--text-muted);text-align:center;padding:2rem">No remediations needed</div>'
        html = '<div class="section-title">Actionable Steps</div>'
        for r in remediations:
            sev = r.get("severity", "medium")
            color = SEV_COLOR.get(sev, "#6B7280")
            ftype = r.get("type", "").replace("_", " ")
            advice = r.get("advice", "")
            html += f"""
            <div class="remed" style="border-color:{color}">
              <div class="remed-title" style="color:{color}">{ftype}</div>
              <div class="remed-text">{advice}</div>
            </div>"""
        return html

    def _filter_btns(self, counts: dict) -> list:
        btns = []
        for sev in ["critical", "high", "medium", "low", "info"]:
            n = counts.get(sev, 0)
            if n:
                color = SEV_COLOR[sev]
                btns.append(
                    f'<button class="filter-btn" onclick="filterFindings(\'{sev}\', this)" '
                    f'style="color:{color};border-color:{color}44">{sev} ({n})</button>'
                )
        return btns
