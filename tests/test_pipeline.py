"""
Unit tests for SOC Triage Pipeline
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import json
import unittest
from triage_pipeline import (
    RawAlert, process_alert, extract_iocs, score_iocs,
    determine_severity, Severity, AlertStatus
)


class TestIOCExtraction(unittest.TestCase):

    def test_extracts_public_ip(self):
        raw = {"destination_ip": "185.220.101.45"}
        iocs = extract_iocs(raw)
        self.assertIn("185.220.101.45", iocs["ips"])

    def test_ignores_private_ip(self):
        raw = {"src_ip": "10.0.0.1", "dst_ip": "192.168.1.100"}
        iocs = extract_iocs(raw)
        self.assertEqual(iocs["ips"], [])

    def test_detects_suspicious_process(self):
        raw = {"process_name": "mimikatz.exe"}
        iocs = extract_iocs(raw)
        self.assertIn("mimikatz.exe", iocs["processes"])

    def test_detects_encoded_powershell(self):
        raw = {"command_line": "powershell -ExecutionPolicy Bypass -enc JABzAD0A"}
        iocs = extract_iocs(raw)
        self.assertTrue(len(iocs["commands"]) > 0)

    def test_extracts_md5_hash(self):
        raw = {"file_hash": "5d41402abc4b2a76b9719d911017c592"}
        iocs = extract_iocs(raw)
        self.assertIn("5d41402abc4b2a76b9719d911017c592", iocs["hashes"])


class TestSeverityClassification(unittest.TestCase):

    def test_ransomware_always_critical(self):
        sev = determine_severity("impact", 10, {"command_line": "vssadmin delete shadows"})
        self.assertEqual(sev, Severity.CRITICAL)

    def test_high_score_is_critical(self):
        sev = determine_severity("discovery", 85, {})
        self.assertEqual(sev, Severity.CRITICAL)

    def test_credential_access_high(self):
        sev = determine_severity("credential_access", 50, {})
        self.assertEqual(sev, Severity.HIGH)

    def test_low_score_discovery_is_low(self):
        sev = determine_severity("discovery", 5, {})
        self.assertEqual(sev, Severity.LOW)

    def test_zero_score_unknown_type_is_info(self):
        sev = determine_severity("unknown_type", 0, {})
        self.assertEqual(sev, Severity.INFO)


class TestFullPipeline(unittest.TestCase):

    def _make_alert(self, event_type, raw_data):
        return RawAlert(
            alert_id  = "TEST-001",
            source    = "EDR",
            timestamp = "2024-11-15T00:00:00Z",
            host      = "TESTHOST",
            user      = "testuser",
            event_type= event_type,
            raw_data  = raw_data,
        )

    def test_mimikatz_produces_critical(self):
        alert = self._make_alert("credential_access", {
            "process_name": "mimikatz.exe",
            "file_hash_md5": "5d41402abc4b2a76b9719d911017c592",
            "destination_ip": "185.220.101.45",
        })
        result = process_alert(alert)
        self.assertEqual(result.severity, Severity.CRITICAL)
        self.assertEqual(result.status, AlertStatus.ESCALATED)
        self.assertGreater(result.ioc_score, 70)

    def test_mitre_techniques_populated(self):
        alert = self._make_alert("lateral_movement", {"process": "psexec.exe"})
        result = process_alert(alert)
        self.assertTrue(len(result.mitre_techniques) > 0)
        self.assertTrue(len(result.mitre_tactics) > 0)

    def test_clean_alert_is_info(self):
        alert = self._make_alert("discovery", {"src_ip": "192.168.1.1", "dst_port": 80})
        result = process_alert(alert)
        self.assertIn(result.severity, (Severity.INFO, Severity.LOW))

    def test_output_fields_present(self):
        alert = self._make_alert("persistence", {"command_line": "schtasks /create /tn Update"})
        result = process_alert(alert)
        self.assertIsNotNone(result.analyst_notes)
        self.assertIsNotNone(result.recommended_action)
        self.assertIsNotNone(result.processed_at)

    def test_ransomware_indicators(self):
        alert = self._make_alert("impact", {
            "command_line": "vssadmin delete shadows /all /quiet && bcdedit /set bootstatuspolicy ignoreallfailures",
            "extension_changes": ".locked",
        })
        result = process_alert(alert)
        self.assertEqual(result.severity, Severity.CRITICAL)


class TestBatchProcessing(unittest.TestCase):

    def test_batch_from_sample_file(self):
        sample_path = os.path.join(os.path.dirname(__file__), "..", "data", "sample_alerts.json")
        with open(sample_path) as f:
            raw_alerts = json.load(f)

        from triage_pipeline import run_batch
        results = run_batch(raw_alerts)

        self.assertEqual(len(results), len(raw_alerts))
        for r in results:
            self.assertIn("severity", r)
            self.assertIn("ioc_score", r)
            self.assertIn("mitre_techniques", r)

        # The mimikatz + malicious IP + known-bad hash alert should be critical
        crit = [r for r in results if r["severity"] == "CRITICAL"]
        self.assertGreater(len(crit), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
