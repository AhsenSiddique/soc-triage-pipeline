// SOC Triage Pipeline — Auto-generated YARA Ruleset
// Generated: 2026-06-28T09:13:05.229191Z
// Rules: 5  |  Skipped (low score): 2
// Minimum IOC score threshold: 30

/*
    Rule: SOC_credential_access_EDR_2024_0001
    Author: SOC Triage Pipeline
    Generated: 2026-06-28
    Severity: CRITICAL
    MITRE: T1003 - OS Credential Dumping, T1110 - Brute Force
    Source Alert: EDR-2024-0001
    Description: Detects credential access activity. IOC Score: 95/100. Source: EDR on WORKSTATION-07.
*/
rule SOC_credential_access_EDR_2024_0001
{
    meta:
        author = "SOC Triage Pipeline"
        date = "2026-06-28"
        severity = "CRITICAL"
        mitre_attack = "T1003 - OS Credential Dumping, T1110 - Brute Force"
        alert_id = "EDR-2024-0001"
        description = "Detects credential access activity. IOC Score: 95/100. Source: EDR on WORKSTATION-07."

    strings:
        $proc = "mimikatz.exe" nocase wide ascii
        $cmd1 = "mimikatz.exe" nocase wide ascii
        $cmd2 = "sekurlsa::logonpasswords" nocase wide ascii
        $keyword = "credential" nocase wide ascii

    condition:
        2 of ($proc, $cmd1, $cmd2, $keyword)
}


/*
    Rule: SOC_command_and_control_FW_2024_0042
    Author: SOC Triage Pipeline
    Generated: 2026-06-28
    Severity: CRITICAL
    MITRE: T1071 - App Layer Protocol, T1095 - Non-App Layer Protocol
    Source Alert: FW-2024-0042
    Description: Detects command and control activity. IOC Score: 40/100. Source: Firewall on WEBSERVER-01.
*/
rule SOC_command_and_control_FW_2024_0042
{
    meta:
        author = "SOC Triage Pipeline"
        date = "2026-06-28"
        severity = "CRITICAL"
        mitre_attack = "T1071 - App Layer Protocol, T1095 - Non-App Layer Protocol"
        alert_id = "FW-2024-0042"
        description = "Detects command and control activity. IOC Score: 40/100. Source: Firewall on WEBSERVER-01."

    strings:
        $keyword = "suspicious" nocase wide ascii

    condition:
        1 of ($keyword)
}


/*
    Rule: SOC_impact_SIEM_2024_0188
    Author: SOC Triage Pipeline
    Generated: 2026-06-28
    Severity: CRITICAL
    MITRE: T1486 - Data Encrypted for Impact, T1490 - Inhibit System Recovery
    Source Alert: SIEM-2024-0188
    Description: Detects impact activity. IOC Score: 56/100. Source: SIEM on FILESERVER-02.
*/
rule SOC_impact_SIEM_2024_0188
{
    meta:
        author = "SOC Triage Pipeline"
        date = "2026-06-28"
        severity = "CRITICAL"
        mitre_attack = "T1486 - Data Encrypted for Impact, T1490 - Inhibit System Recovery"
        alert_id = "SIEM-2024-0188"
        description = "Detects impact activity. IOC Score: 56/100. Source: SIEM on FILESERVER-02."

    strings:
        $cmd1 = "vssadmin" nocase wide ascii
        $cmd2 = "shadows" nocase wide ascii
        $cmd3 = "bcdedit" nocase wide ascii
        $ext = ".locked" nocase wide ascii
        $keyword = "shadow" nocase wide ascii

    condition:
        2 of ($cmd1, $cmd2, $cmd3, $ext, $keyword)
}


/*
    Rule: SOC_defense_evasion_EDR_2024_0055
    Author: SOC Triage Pipeline
    Generated: 2026-06-28
    Severity: CRITICAL
    MITRE: T1027 - Obfuscated Files, T1562 - Impair Defenses
    Source Alert: EDR-2024-0055
    Description: Detects defense evasion activity. IOC Score: 100/100. Source: EDR on LAPTOP-14.
*/
rule SOC_defense_evasion_EDR_2024_0055
{
    meta:
        author = "SOC Triage Pipeline"
        date = "2026-06-28"
        severity = "CRITICAL"
        mitre_attack = "T1027 - Obfuscated Files, T1562 - Impair Defenses"
        alert_id = "EDR-2024-0055"
        description = "Detects defense evasion activity. IOC Score: 100/100. Source: EDR on LAPTOP-14."

    strings:
        $proc = "powershell.exe" nocase wide ascii
        $cmd1 = "powershell" nocase wide ascii
        $cmd2 = "JABzAD0ATgBlAHcA..." nocase wide ascii
        $keyword = "powershell" nocase wide ascii

    condition:
        2 of ($proc, $cmd1, $cmd2, $keyword)
}


/*
    Rule: SOC_lateral_movement_SIEM_2024_0201
    Author: SOC Triage Pipeline
    Generated: 2026-06-28
    Severity: HIGH
    MITRE: T1021 - Remote Services, T1550 - Use Alternate Auth Material
    Source Alert: SIEM-2024-0201
    Description: Detects lateral movement activity. IOC Score: 50/100. Source: SIEM on DC-01.
*/
rule SOC_lateral_movement_SIEM_2024_0201
{
    meta:
        author = "SOC Triage Pipeline"
        date = "2026-06-28"
        severity = "HIGH"
        mitre_attack = "T1021 - Remote Services, T1550 - Use Alternate Auth Material"
        alert_id = "SIEM-2024-0201"
        description = "Detects lateral movement activity. IOC Score: 50/100. Source: SIEM on DC-01."

    strings:
        $keyword = "suspicious" nocase wide ascii

    condition:
        1 of ($keyword)
}
