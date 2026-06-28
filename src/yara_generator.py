"""
YARA Rule Generator
===================
Generates YARA rules from enriched alert data.
Extracts behavioral and IOC patterns to create
detection rules usable in EDR/XDR and AV platforms.
"""

import json
import re
from datetime import datetime


YARA_TEMPLATE = """\
/*
    Rule: {rule_name}
    Author: SOC Triage Pipeline
    Generated: {date}
    Severity: {severity}
    MITRE: {mitre}
    Source Alert: {alert_id}
    Description: {description}
*/
rule {rule_name}
{{
    meta:
        author = "SOC Triage Pipeline"
        date = "{date}"
        severity = "{severity}"
        mitre_attack = "{mitre}"
        alert_id = "{alert_id}"
        description = "{description}"

    strings:
{strings_block}

    condition:
        {condition}
}}
"""


def sanitize_name(text: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_]", "_", text).strip("_")


def extract_strings_from_alert(alert: dict) -> list[tuple[str, str]]:
    """Extract high-value strings/patterns from raw alert data."""
    found = []
    raw = alert.get("raw_data", {})

    # Suspicious process names
    proc = raw.get("process_name", "")
    if proc and proc not in ("cmd.exe", "explorer.exe", "svchost.exe"):
        found.append(("$proc", proc.lower()))

    # Command line patterns — strip execution flags but keep key tokens
    cmd = raw.get("command_line", "")
    if cmd:
        # Grab meaningful tokens (skip short flags)
        tokens = [t for t in cmd.split() if len(t) > 6 and not t.startswith("-")]
        for i, token in enumerate(tokens[:3]):
            found.append((f"$cmd{i+1}", token))

    # File extensions from ransomware
    ext = raw.get("extension_changes", "")
    if ext:
        found.append(("$ext", ext))

    # Alert name keywords
    alert_name = raw.get("alert_name", "")
    if alert_name:
        # Pull the most descriptive word
        words = [w for w in alert_name.split() if len(w) > 5]
        if words:
            found.append(("$keyword", words[0].lower()))

    return found


def strings_block(pairs: list[tuple[str, str]]) -> str:
    lines = []
    for name, value in pairs:
        escaped = value.replace("\\", "\\\\").replace('"', '\\"')
        lines.append(f'        {name} = "{escaped}" nocase wide ascii')
    return "\n".join(lines) if lines else '        $placeholder = "REPLACE_WITH_INDICATOR"'


def build_condition(pairs: list[tuple[str, str]], severity: str) -> str:
    if not pairs:
        return "any of them"
    names = [p[0] for p in pairs]
    if severity in ("CRITICAL", "HIGH"):
        # Require at least 2 hits for precision
        threshold = min(2, len(names))
        return f"{threshold} of ({', '.join(names)})"
    return f"any of ({', '.join(names)})"


def generate_yara_rule(alert: dict) -> str:
    rule_name = "SOC_" + sanitize_name(
        f"{alert['event_type']}_{alert['alert_id'].replace('-', '_')}"
    )
    pairs = extract_strings_from_alert(alert)
    mitre = ", ".join(alert.get("mitre_techniques", ["Unknown"])[:2])
    description = (
        f"Detects {alert['event_type'].replace('_', ' ')} activity. "
        f"IOC Score: {alert.get('ioc_score', 0)}/100. "
        f"Source: {alert['source']} on {alert['host']}."
    )

    return YARA_TEMPLATE.format(
        rule_name    = rule_name,
        date         = datetime.utcnow().strftime("%Y-%m-%d"),
        severity     = alert.get("severity", "UNKNOWN"),
        mitre        = mitre,
        alert_id     = alert["alert_id"],
        description  = description,
        strings_block= strings_block(pairs),
        condition    = build_condition(pairs, alert.get("severity", "LOW")),
    )


def generate_ruleset(enriched_alerts: list[dict], min_score: int = 30) -> str:
    """Generate a full YARA ruleset from enriched alerts above a score threshold."""
    rules = []
    skipped = 0

    for alert in enriched_alerts:
        if alert.get("ioc_score", 0) >= min_score:
            rules.append(generate_yara_rule(alert))
        else:
            skipped += 1

    header = (
        f"// SOC Triage Pipeline — Auto-generated YARA Ruleset\n"
        f"// Generated: {datetime.utcnow().isoformat()}Z\n"
        f"// Rules: {len(rules)}  |  Skipped (low score): {skipped}\n"
        f"// Minimum IOC score threshold: {min_score}\n\n"
    )

    return header + "\n\n".join(rules)


if __name__ == "__main__":
    import sys

    input_file  = sys.argv[1] if len(sys.argv) > 1 else "data/enriched_alerts.json"
    output_file = sys.argv[2] if len(sys.argv) > 2 else "data/generated_rules.yar"

    with open(input_file) as f:
        alerts = json.load(f)

    ruleset = generate_ruleset(alerts, min_score=30)

    with open(output_file, "w") as f:
        f.write(ruleset)

    print(f"[+] YARA ruleset written to {output_file}")
    print(f"    Rules generated: {ruleset.count('rule SOC_')}")
