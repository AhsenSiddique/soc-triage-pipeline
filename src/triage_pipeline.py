"""
SOC Alert Triage & Enrichment Pipeline
=======================================
Ingests raw security alerts, enriches with threat intel,
scores IOCs, maps to MITRE ATT&CK, and outputs structured
analyst-ready findings with severity classification.
"""

import json
import hashlib
import ipaddress
import re
from datetime import datetime, timezone
from dataclasses import dataclass, field, asdict
from typing import Optional
from enum import Enum

# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"
    INFO     = "INFO"


class AlertStatus(str, Enum):
    NEW        = "NEW"
    TRIAGED    = "TRIAGED"
    ESCALATED  = "ESCALATED"
    CLOSED_FP  = "CLOSED_FP"


@dataclass
class RawAlert:
    alert_id: str
    source: str                    # e.g. "EDR", "SIEM", "Firewall"
    timestamp: str
    host: str
    user: Optional[str]
    event_type: str
    raw_data: dict


@dataclass
class EnrichedAlert:
    alert_id: str
    source: str
    timestamp: str
    host: str
    user: Optional[str]
    event_type: str
    severity: Severity
    status: AlertStatus
    ioc_score: int                 # 0–100
    mitre_techniques: list[str]
    mitre_tactics: list[str]
    enrichments: dict
    analyst_notes: str
    recommended_action: str
    raw_data: dict
    processed_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


# ---------------------------------------------------------------------------
# Threat Intel (simulated — swap in real feeds: VirusTotal, AbuseIPDB, etc.)
# ---------------------------------------------------------------------------

KNOWN_MALICIOUS_IPS = {
    "185.220.101.45": {"reputation": "TOR exit node", "confidence": 90},
    "198.199.80.111": {"reputation": "C2 server", "confidence": 95},
    "45.33.32.156":   {"reputation": "Scanner / Shodan", "confidence": 70},
    "89.248.167.131": {"reputation": "Mass scanner", "confidence": 75},
}

KNOWN_MALICIOUS_HASHES = {
    "d41d8cd98f00b204e9800998ecf8427e": {"family": "Generic dropper", "confidence": 85},
    "5d41402abc4b2a76b9719d911017c592": {"family": "Mimikatz variant", "confidence": 98},
}

SUSPICIOUS_PROCESSES = {
    "mimikatz.exe", "procdump.exe", "psexec.exe", "wce.exe",
    "cobalt strike", "meterpreter", "powersploit", "certutil.exe",
    "regsvr32.exe", "mshta.exe", "wscript.exe", "cscript.exe",
}

SUSPICIOUS_COMMANDS = [
    r"net\s+user\s+.*\/add",
    r"powershell.*-enc",
    r"powershell.*bypass",
    r"cmd.*\/c.*ping.*-n",
    r"whoami\s*\/all",
    r"vssadmin.*delete.*shadows",
    r"bcdedit.*bootstatuspolicy",
    r"wmic.*shadowcopy.*delete",
    r"reg\s+add.*run",
    r"schtasks.*\/create",
    r"curl.*\|\s*bash",
    r"wget.*\|\s*sh",
]

# ---------------------------------------------------------------------------
# MITRE ATT&CK mapping
# ---------------------------------------------------------------------------

MITRE_MAP = {
    # event_type -> (techniques, tactics)
    "credential_access":    (["T1003 - OS Credential Dumping", "T1110 - Brute Force"],
                             ["TA0006 - Credential Access"]),
    "lateral_movement":     (["T1021 - Remote Services", "T1550 - Use Alternate Auth Material"],
                             ["TA0008 - Lateral Movement"]),
    "defense_evasion":      (["T1027 - Obfuscated Files", "T1562 - Impair Defenses"],
                             ["TA0005 - Defense Evasion"]),
    "persistence":          (["T1547 - Boot/Logon Autostart", "T1053 - Scheduled Task"],
                             ["TA0003 - Persistence"]),
    "execution":            (["T1059 - Command & Scripting Interpreter", "T1204 - User Execution"],
                             ["TA0002 - Execution"]),
    "exfiltration":         (["T1041 - Exfiltration Over C2 Channel", "T1048 - Exfil Over Alt Protocol"],
                             ["TA0010 - Exfiltration"]),
    "impact":               (["T1486 - Data Encrypted for Impact", "T1490 - Inhibit System Recovery"],
                             ["TA0040 - Impact"]),
    "command_and_control":  (["T1071 - App Layer Protocol", "T1095 - Non-App Layer Protocol"],
                             ["TA0011 - Command and Control"]),
    "discovery":            (["T1082 - System Info Discovery", "T1083 - File & Dir Discovery"],
                             ["TA0007 - Discovery"]),
    "initial_access":       (["T1566 - Phishing", "T1190 - Exploit Public-Facing Application"],
                             ["TA0001 - Initial Access"]),
}

RECOMMENDED_ACTIONS = {
    Severity.CRITICAL: "IMMEDIATE: Isolate host, engage IR team, preserve forensic artifacts, notify stakeholders.",
    Severity.HIGH:     "URGENT: Contain affected asset, investigate scope, escalate to L2/L3 within 30 minutes.",
    Severity.MEDIUM:   "INVESTIGATE: Review full event context, check correlated alerts, escalate if confirmed.",
    Severity.LOW:      "MONITOR: Log and correlate. Investigate if pattern repeats within 24h.",
    Severity.INFO:     "LOG: Informational only. No immediate action required.",
}

# ---------------------------------------------------------------------------
# Core enrichment functions
# ---------------------------------------------------------------------------

def extract_iocs(raw_data: dict) -> dict:
    """Pull IPs, hashes, domains, processes from raw alert data."""
    iocs = {"ips": [], "hashes": [], "domains": [], "processes": [], "commands": []}
    text = json.dumps(raw_data).lower()

    # IPs
    for token in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text):
        try:
            ipaddress.ip_address(token)
            if not ipaddress.ip_address(token).is_private:
                iocs["ips"].append(token)
        except ValueError:
            pass

    # MD5/SHA256 hashes
    iocs["hashes"] = re.findall(r"\b[a-f0-9]{32}\b|\b[a-f0-9]{64}\b", text)

    # Domains
    iocs["domains"] = re.findall(
        r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|ru|cn|cc|xyz|top|info)\b",
        text
    )

    # Processes
    for proc in SUSPICIOUS_PROCESSES:
        if proc in text:
            iocs["processes"].append(proc)

    # Commands
    for pattern in SUSPICIOUS_COMMANDS:
        if re.search(pattern, text, re.IGNORECASE):
            iocs["commands"].append(pattern)

    return iocs


def enrich_ip(ip: str) -> dict:
    """Check IP against threat intel. Extend with live API calls as needed."""
    if ip in KNOWN_MALICIOUS_IPS:
        return {"status": "MALICIOUS", **KNOWN_MALICIOUS_IPS[ip]}
    # Simulate heuristic for suspicious ranges
    first_octet = int(ip.split(".")[0])
    if first_octet in (185, 45, 89, 91, 194):
        return {"status": "SUSPICIOUS", "reputation": "Hosting/VPN range", "confidence": 40}
    return {"status": "UNKNOWN", "reputation": "No intel", "confidence": 0}


def enrich_hash(h: str) -> dict:
    if h in KNOWN_MALICIOUS_HASHES:
        return {"status": "MALICIOUS", **KNOWN_MALICIOUS_HASHES[h]}
    return {"status": "UNKNOWN", "reputation": "Not in local intel", "confidence": 0}


def score_iocs(iocs: dict, enrichments: dict) -> int:
    """
    Composite IOC risk score (0–100).
    Higher = more confident this is a genuine threat.
    """
    score = 0

    for ip_data in enrichments.get("ip_intel", {}).values():
        if ip_data["status"] == "MALICIOUS":
            score += 40
        elif ip_data["status"] == "SUSPICIOUS":
            score += 15

    for hash_data in enrichments.get("hash_intel", {}).values():
        if hash_data["status"] == "MALICIOUS":
            score += 45

    score += min(len(iocs["processes"]) * 10, 20)
    score += min(len(iocs["commands"]) * 8, 16)

    return min(score, 100)


def determine_severity(event_type: str, ioc_score: int, raw_data: dict) -> Severity:
    """Map event type + IOC score to CVSS-style severity band."""
    text = json.dumps(raw_data).lower()

    # Ransomware / destructive indicators — always critical
    if any(kw in text for kw in ("vssadmin delete", "bcdedit", "shadowcopy", "ransom")):
        return Severity.CRITICAL

    if ioc_score >= 80 or event_type in ("impact", "exfiltration", "command_and_control"):
        return Severity.CRITICAL
    if ioc_score >= 55 or event_type in ("lateral_movement", "credential_access"):
        return Severity.HIGH
    if ioc_score >= 30 or event_type in ("persistence", "defense_evasion"):
        return Severity.MEDIUM
    if ioc_score >= 10 or event_type in ("discovery", "execution"):
        return Severity.LOW
    return Severity.INFO


def build_analyst_notes(iocs: dict, enrichments: dict, ioc_score: int) -> str:
    notes = []

    mal_ips = [ip for ip, d in enrichments.get("ip_intel", {}).items() if d["status"] == "MALICIOUS"]
    if mal_ips:
        notes.append(f"Malicious IPs detected: {', '.join(mal_ips)}.")

    mal_hashes = [h for h, d in enrichments.get("hash_intel", {}).items() if d["status"] == "MALICIOUS"]
    if mal_hashes:
        notes.append(f"Known-bad file hash(es): {', '.join(mal_hashes)}.")

    if iocs["processes"]:
        notes.append(f"Suspicious process(es) observed: {', '.join(iocs['processes'])}.")

    if iocs["commands"]:
        notes.append(f"{len(iocs['commands'])} suspicious command pattern(s) matched.")

    notes.append(f"Composite IOC score: {ioc_score}/100.")

    return " ".join(notes) if notes else "No high-confidence indicators found. Review raw data."


# ---------------------------------------------------------------------------
# Pipeline entry point
# ---------------------------------------------------------------------------

def process_alert(raw: RawAlert) -> EnrichedAlert:
    """Full triage pipeline: extract → enrich → score → classify → output."""

    iocs = extract_iocs(raw.raw_data)

    enrichments = {
        "ip_intel":   {ip: enrich_ip(ip) for ip in iocs["ips"]},
        "hash_intel": {h: enrich_hash(h) for h in iocs["hashes"]},
        "iocs":       iocs,
    }

    ioc_score = score_iocs(iocs, enrichments)
    severity  = determine_severity(raw.event_type, ioc_score, raw.raw_data)
    techniques, tactics = MITRE_MAP.get(raw.event_type, (["T0000 - Unclassified"], ["TA0000 - Unknown"]))

    status = AlertStatus.ESCALATED if severity in (Severity.CRITICAL, Severity.HIGH) else AlertStatus.TRIAGED

    return EnrichedAlert(
        alert_id           = raw.alert_id,
        source             = raw.source,
        timestamp          = raw.timestamp,
        host               = raw.host,
        user               = raw.user,
        event_type         = raw.event_type,
        severity           = severity,
        status             = status,
        ioc_score          = ioc_score,
        mitre_techniques   = techniques,
        mitre_tactics      = tactics,
        enrichments        = enrichments,
        analyst_notes      = build_analyst_notes(iocs, enrichments, ioc_score),
        recommended_action = RECOMMENDED_ACTIONS[severity],
        raw_data           = raw.raw_data,
    )


def run_batch(alerts: list[dict]) -> list[dict]:
    """Process a list of raw alert dicts and return enriched results."""
    results = []
    for a in alerts:
        raw = RawAlert(**a)
        enriched = process_alert(raw)
        results.append(asdict(enriched))
    return results


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import sys

    input_file  = sys.argv[1] if len(sys.argv) > 1 else "data/sample_alerts.json"
    output_file = sys.argv[2] if len(sys.argv) > 2 else "data/enriched_alerts.json"

    with open(input_file) as f:
        raw_alerts = json.load(f)

    enriched = run_batch(raw_alerts)

    with open(output_file, "w") as f:
        json.dump(enriched, f, indent=2)

    print(f"[+] Processed {len(enriched)} alerts → {output_file}")
    for a in enriched:
        print(f"    [{a['severity']:8s}] {a['alert_id']} | score={a['ioc_score']:3d} | {a['event_type']}")
