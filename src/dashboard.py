"""
SOC Dashboard Report Generator
================================
Produces a self-contained HTML dashboard from enriched alert data.
No external dependencies — single file, open in any browser.
"""

import json
import sys
from collections import Counter
from datetime import datetime


SEVERITY_COLORS = {
    "CRITICAL": "#dc2626",
    "HIGH":     "#ea580c",
    "MEDIUM":   "#d97706",
    "LOW":      "#2563eb",
    "INFO":     "#6b7280",
}

STATUS_COLORS = {
    "ESCALATED":  "#dc2626",
    "TRIAGED":    "#2563eb",
    "NEW":        "#9333ea",
    "CLOSED_FP":  "#16a34a",
}


def build_severity_chart(counts: dict) -> str:
    """SVG horizontal bar chart for severity distribution."""
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    total = sum(counts.values()) or 1
    bars = ""
    y = 0
    for sev in order:
        count = counts.get(sev, 0)
        width_pct = (count / total) * 100
        color = SEVERITY_COLORS.get(sev, "#999")
        bars += f"""
        <g transform="translate(0,{y})">
          <text x="80" y="15" text-anchor="end" font-size="12" fill="#374151">{sev}</text>
          <rect x="90" y="4" width="{width_pct * 3:.1f}" height="16" fill="{color}" rx="3"/>
          <text x="{90 + width_pct * 3 + 6:.1f}" y="16" font-size="12" fill="#374151" font-weight="bold">{count}</text>
        </g>"""
        y += 34
    return f'<svg width="420" height="{y + 10}" xmlns="http://www.w3.org/2000/svg">{bars}</svg>'


def build_mitre_chart(techniques: list) -> str:
    """SVG bar chart for top MITRE techniques."""
    counts = Counter(techniques)
    top = counts.most_common(8)
    if not top:
        return "<p>No MITRE data</p>"

    max_count = top[0][1]
    bars = ""
    y = 0
    for tech, count in top:
        short = tech.split(" - ")[0] if " - " in tech else tech
        label = tech[len(short)+3:][:35] + ("…" if len(tech[len(short)+3:]) > 35 else "")
        width = (count / max_count) * 200
        bars += f"""
        <g transform="translate(0,{y})">
          <text x="60" y="15" text-anchor="end" font-size="11" fill="#1e3a5f" font-weight="bold">{short}</text>
          <rect x="65" y="4" width="{width:.0f}" height="16" fill="#1e40af" rx="3"/>
          <text x="{65 + width + 5:.0f}" y="16" font-size="11" fill="#374151">{label}</text>
        </g>"""
        y += 30
    return f'<svg width="560" height="{y + 10}" xmlns="http://www.w3.org/2000/svg">{bars}</svg>'


def build_score_sparkline(alerts: list) -> str:
    """SVG sparkline of IOC scores across alerts."""
    scores = [a.get("ioc_score", 0) for a in alerts]
    if not scores:
        return ""
    w, h = 380, 60
    n = len(scores)
    step = w / max(n - 1, 1)
    points = " ".join(
        f"{i * step:.1f},{h - (s / 100) * (h - 8):.1f}"
        for i, s in enumerate(scores)
    )
    # Colour zones
    zones = f"""
    <rect x="0" y="0" width="{w}" height="{h*0.2:.0f}" fill="#fef2f2" opacity="0.5"/>
    <rect x="0" y="{h*0.2:.0f}" width="{w}" height="{h*0.25:.0f}" fill="#fff7ed" opacity="0.5"/>
    <rect x="0" y="{h*0.45:.0f}" width="{w}" height="{h*0.55:.0f}" fill="#f0f9ff" opacity="0.5"/>
    """
    return f"""
    <svg width="{w}" height="{h}" xmlns="http://www.w3.org/2000/svg">
      {zones}
      <polyline points="{points}" fill="none" stroke="#1e40af" stroke-width="2.5" stroke-linejoin="round"/>
      {"".join(f'<circle cx="{i*step:.1f}" cy="{h-(s/100)*(h-8):.1f}" r="4" fill="{SEVERITY_COLORS.get(alerts[i].get("severity","INFO"), "#999")}"/>' for i, s in enumerate(scores))}
      <text x="2" y="10" font-size="9" fill="#dc2626">CRITICAL</text>
      <text x="2" y="{h*0.42:.0f}" font-size="9" fill="#d97706">MEDIUM</text>
      <text x="2" y="{h-2:.0f}" font-size="9" fill="#2563eb">LOW</text>
    </svg>"""


def alert_rows(alerts: list) -> str:
    rows = ""
    for a in alerts:
        sev = a.get("severity", "INFO")
        color = SEVERITY_COLORS.get(sev, "#999")
        score = a.get("ioc_score", 0)
        score_bar = f'<div style="background:#e5e7eb;border-radius:4px;height:8px;width:80px;display:inline-block;vertical-align:middle"><div style="background:{color};width:{score}%;height:100%;border-radius:4px"></div></div> <small>{score}</small>'
        status_color = STATUS_COLORS.get(a.get("status", "NEW"), "#999")
        techniques = "<br>".join(a.get("mitre_techniques", []))
        rows += f"""
        <tr>
          <td style="font-family:monospace;font-size:12px">{a['alert_id']}</td>
          <td>{a['source']}</td>
          <td>{a['host']}</td>
          <td>{a.get('user') or '—'}</td>
          <td><span style="background:{color};color:white;padding:2px 8px;border-radius:12px;font-size:11px;font-weight:bold">{sev}</span></td>
          <td>{score_bar}</td>
          <td style="font-size:11px;color:#374151">{techniques}</td>
          <td><span style="background:{status_color};color:white;padding:2px 8px;border-radius:12px;font-size:11px">{a.get('status','NEW')}</span></td>
          <td style="font-size:11px;max-width:260px">{a.get('analyst_notes','')}</td>
        </tr>"""
    return rows


def generate_dashboard(alerts: list) -> str:
    sev_counts = Counter(a.get("severity") for a in alerts)
    status_counts = Counter(a.get("status") for a in alerts)
    source_counts = Counter(a.get("source") for a in alerts)

    all_techniques = []
    for a in alerts:
        all_techniques.extend(a.get("mitre_techniques", []))

    critical_count = sev_counts.get("CRITICAL", 0)
    high_count     = sev_counts.get("HIGH", 0)
    escalated      = status_counts.get("ESCALATED", 0)
    avg_score      = int(sum(a.get("ioc_score", 0) for a in alerts) / max(len(alerts), 1))

    source_pills = "".join(
        f'<span style="background:#e0e7ff;color:#1e40af;padding:3px 10px;border-radius:12px;font-size:12px;margin:2px">{s}: <b>{c}</b></span>'
        for s, c in source_counts.items()
    )

    generated = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SOC Triage Dashboard</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #f8fafc; color: #1e293b; }}
  header {{ background: #0f172a; color: white; padding: 18px 32px; display:flex; justify-content:space-between; align-items:center; }}
  header h1 {{ font-size: 20px; font-weight: 700; letter-spacing: -0.3px; }}
  header p {{ font-size: 12px; color: #94a3b8; }}
  .dot {{ width:8px;height:8px;background:#22c55e;border-radius:50%;display:inline-block;margin-right:6px;animation:pulse 1.5s infinite; }}
  @keyframes pulse {{ 0%,100%{{opacity:1}} 50%{{opacity:0.4}} }}
  .container {{ max-width: 1400px; margin: 0 auto; padding: 24px; }}
  .kpi-row {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-bottom: 24px; }}
  .kpi {{ background: white; border-radius: 10px; padding: 20px 24px; border-left: 4px solid; box-shadow: 0 1px 3px rgba(0,0,0,.07); }}
  .kpi .num {{ font-size: 36px; font-weight: 800; line-height: 1; }}
  .kpi .label {{ font-size: 12px; color: #64748b; margin-top: 4px; text-transform: uppercase; letter-spacing: 0.5px; }}
  .charts-row {{ display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 16px; margin-bottom: 24px; }}
  .card {{ background: white; border-radius: 10px; padding: 20px; box-shadow: 0 1px 3px rgba(0,0,0,.07); }}
  .card h3 {{ font-size: 13px; font-weight: 700; color: #475569; text-transform: uppercase; letter-spacing: 0.5px; margin-bottom: 16px; }}
  .table-card {{ background: white; border-radius: 10px; padding: 20px; box-shadow: 0 1px 3px rgba(0,0,0,.07); overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
  th {{ background: #f1f5f9; padding: 10px 12px; text-align: left; font-size: 11px; color: #64748b; text-transform: uppercase; letter-spacing: 0.5px; position: sticky; top: 0; }}
  td {{ padding: 10px 12px; border-bottom: 1px solid #f1f5f9; vertical-align: top; }}
  tr:hover td {{ background: #fafafa; }}
  .sources {{ margin-bottom: 12px; }}
  footer {{ text-align: center; padding: 20px; font-size: 11px; color: #94a3b8; }}
</style>
</head>
<body>
<header>
  <div>
    <h1><span class="dot"></span>SOC Triage Pipeline — Alert Dashboard</h1>
    <p>AI-assisted IOC enrichment · MITRE ATT&amp;CK mapping · Automated severity classification</p>
  </div>
  <div style="text-align:right">
    <div style="font-size:12px;color:#94a3b8">Generated</div>
    <div style="font-size:13px;color:white;font-weight:600">{generated}</div>
  </div>
</header>

<div class="container">

  <!-- KPIs -->
  <div class="kpi-row">
    <div class="kpi" style="border-color:#dc2626">
      <div class="num" style="color:#dc2626">{critical_count}</div>
      <div class="label">Critical Alerts</div>
    </div>
    <div class="kpi" style="border-color:#ea580c">
      <div class="num" style="color:#ea580c">{high_count}</div>
      <div class="label">High Severity</div>
    </div>
    <div class="kpi" style="border-color:#7c3aed">
      <div class="num" style="color:#7c3aed">{escalated}</div>
      <div class="label">Escalated</div>
    </div>
    <div class="kpi" style="border-color:#1e40af">
      <div class="num" style="color:#1e40af">{avg_score}</div>
      <div class="label">Avg IOC Score /100</div>
    </div>
  </div>

  <!-- Charts -->
  <div class="charts-row">
    <div class="card">
      <h3>Severity Distribution</h3>
      {build_severity_chart(sev_counts)}
    </div>
    <div class="card">
      <h3>MITRE ATT&amp;CK Techniques</h3>
      {build_mitre_chart(all_techniques)}
    </div>
    <div class="card">
      <h3>IOC Score Trend (per alert)</h3>
      {build_score_sparkline(alerts)}
      <div class="sources" style="margin-top:16px">
        <div style="font-size:11px;color:#64748b;margin-bottom:6px;font-weight:600">ALERT SOURCES</div>
        {source_pills}
      </div>
    </div>
  </div>

  <!-- Alert table -->
  <div class="table-card">
    <h3 style="font-size:13px;font-weight:700;color:#475569;text-transform:uppercase;letter-spacing:.5px;margin-bottom:16px">
      Alert Triage Results — {len(alerts)} Alerts Processed
    </h3>
    <table>
      <thead>
        <tr>
          <th>Alert ID</th><th>Source</th><th>Host</th><th>User</th>
          <th>Severity</th><th>IOC Score</th><th>MITRE Techniques</th>
          <th>Status</th><th>Analyst Notes</th>
        </tr>
      </thead>
      <tbody>
        {alert_rows(alerts)}
      </tbody>
    </table>
  </div>

</div>
<footer>SOC Triage Pipeline · github.com/AhsenSiddique · Powered by Python</footer>
</body>
</html>"""


if __name__ == "__main__":
    input_file  = sys.argv[1] if len(sys.argv) > 1 else "data/enriched_alerts.json"
    output_file = sys.argv[2] if len(sys.argv) > 2 else "dashboards/soc_dashboard.html"

    with open(input_file) as f:
        alerts = json.load(f)

    html = generate_dashboard(alerts)

    with open(output_file, "w") as f:
        f.write(html)

    print(f"[+] Dashboard written to {output_file}")
