# SOC Alert Triage & Enrichment Pipeline

Automated alert triage pipeline for Security Operations — ingests raw security alerts, enriches with threat intel, scores IOCs, maps to MITRE ATT&CK, generates YARA detection rules, and produces a self-contained HTML dashboard.

Built to demonstrate real SOC automation workflows: the same patterns used in managed detection & response environments to cut manual triage time and maintain alert quality at scale.

---

## What it does

**1. Alert ingestion** — accepts raw alerts from EDR, SIEM, or firewall in JSON format

**2. IOC extraction** — pulls IPs, file hashes, domains, process names, and command-line patterns from raw event data

**3. Threat intel enrichment** — checks IOCs against threat feeds (simulated; plug in VirusTotal, AbuseIPDB, or internal feeds)

**4. IOC scoring** — composite 0–100 risk score weighted by indicator type and confidence

**5. Severity classification** — CRITICAL / HIGH / MEDIUM / LOW / INFO based on event type + IOC score + behavioral heuristics (ransomware patterns always escalate to CRITICAL)

**6. MITRE ATT&CK mapping** — maps each alert to relevant techniques and tactics

**7. YARA rule generation** — auto-generates YARA rules from enriched alerts above a configurable score threshold

**8. HTML dashboard** — self-contained visual dashboard with KPIs, charts, and full alert table

---

## Quick start

```bash
git clone https://github.com/AhsenSiddique/soc-triage-pipeline
cd soc-triage-pipeline

# Run the triage pipeline on sample alerts
python src/triage_pipeline.py data/sample_alerts.json data/enriched_alerts.json

# Generate YARA rules from enriched output
python src/yara_generator.py data/enriched_alerts.json data/generated_rules.yar

# Build the HTML dashboard
python src/dashboard.py data/enriched_alerts.json dashboards/soc_dashboard.html

# Open the dashboard
open dashboards/soc_dashboard.html   # macOS
xdg-open dashboards/soc_dashboard.html  # Linux
```

**No external dependencies.** Pure Python standard library.

---

## Running tests

```bash
python -m pytest tests/ -v
# or
python -m unittest discover tests/
```

---

## Project structure

```
soc-triage-pipeline/
├── src/
│   ├── triage_pipeline.py   # Core enrichment & scoring engine
│   ├── yara_generator.py    # YARA rule generator
│   └── dashboard.py         # HTML dashboard generator
├── data/
│   ├── sample_alerts.json   # 7 realistic sample alerts (EDR, SIEM, Firewall)
│   ├── enriched_alerts.json # Pipeline output (generated)
│   └── generated_rules.yar  # YARA ruleset (generated)
├── dashboards/
│   └── soc_dashboard.html   # Visual dashboard (generated)
├── tests/
│   └── test_pipeline.py     # Unit + integration tests
└── README.md
```

---

## Sample alerts included

| Alert ID | Source | Event Type | Expected Severity |
|---|---|---|---|
| EDR-2024-0001 | EDR | Credential Access (Mimikatz) | CRITICAL |
| FW-2024-0042 | Firewall | C2 Beacon (port 4444) | CRITICAL |
| SIEM-2024-0188 | SIEM | Ransomware (shadow copy deletion) | CRITICAL |
| EDR-2024-0055 | EDR | Defense Evasion (PowerShell enc) | HIGH |
| SIEM-2024-0201 | SIEM | Lateral Movement (PsExec/NTLM) | HIGH |
| EDR-2024-0099 | EDR | Persistence (scheduled task) | MEDIUM |
| FW-2024-0070 | Firewall | Discovery (internal scan) | LOW |

---

## Extending the pipeline

**Live threat intel feeds**

```python
# In triage_pipeline.py, replace enrich_ip() with:
import requests

def enrich_ip(ip: str) -> dict:
    r = requests.get(f"https://api.abuseipdb.com/api/v2/check",
                     params={"ipAddress": ip, "maxAgeInDays": 90},
                     headers={"Key": "YOUR_KEY", "Accept": "application/json"})
    data = r.json().get("data", {})
    return {
        "status": "MALICIOUS" if data.get("abuseConfidenceScore", 0) > 50 else "UNKNOWN",
        "confidence": data.get("abuseConfidenceScore", 0),
        "reputation": data.get("usageType", "Unknown"),
    }
```

**SIEM integration** — pipe enriched output directly to your SIEM via its API (Splunk HEC, Microsoft Sentinel REST, Elastic ingest)

**SOAR playbook trigger** — POST enriched alerts with `severity=CRITICAL` to a SOAR webhook for automated containment

---

## MITRE ATT&CK coverage

| Tactic | Techniques Mapped |
|---|---|
| Initial Access | T1566 Phishing, T1190 Exploit Public App |
| Execution | T1059 Scripting Interpreter, T1204 User Execution |
| Persistence | T1547 Autostart, T1053 Scheduled Task |
| Defense Evasion | T1027 Obfuscation, T1562 Impair Defenses |
| Credential Access | T1003 Credential Dumping, T1110 Brute Force |
| Discovery | T1082 System Info, T1083 File Discovery |
| Lateral Movement | T1021 Remote Services, T1550 Alt Auth Material |
| Command & Control | T1071 App Layer Protocol, T1095 Non-App Layer |
| Exfiltration | T1041 Exfil Over C2, T1048 Alt Protocol |
| Impact | T1486 Data Encrypted, T1490 Inhibit Recovery |

---

## Skills demonstrated

- Alert triage and IOC correlation across EDR, SIEM, and firewall sources
- Threat intel enrichment and IOC scoring (pluggable feed architecture)
- MITRE ATT&CK technique and tactic mapping
- YARA rule generation from behavioral indicators
- Python automation for detection engineering
- SOC documentation and structured analyst output
- Designed for integration with SIEM ingest pipelines and SOAR playbooks

---

*Built by Ahsen Siddique — [linkedin.com/in/ahsen-s-8ab384305](https://linkedin.com/in/ahsen-s-8ab384305) · [github.com/AhsenSiddique](https://github.com/AhsenSiddique)*
