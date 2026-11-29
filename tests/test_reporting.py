
from unittest.mock import patch

from reporting.report_generator import (
    generate_json_report,
    generate_pdf_report,
)


SAMPLE_REPORT = {
    "report_metadata": {
        "platform": "ThreatLens",
        "report_type": "Incident Report",
        "generated_at": "2026-11-22T16:00:00+00:00",
    },
    "incident": {
        "id": 1,
        "title": "Encoded PowerShell Execution",
        "description": "Synthetic test incident",
        "severity": "medium",
        "priority": "medium",
        "priority_score": 33,
        "status": "open",
        "created_at": "2026-11-22T15:00:00",
        "updated_at": "2026-11-22T15:00:00",
        "resolved_at": None,
        "alert_count": 1,
    },
    "risk_assessment": {
        "score": 33,
        "priority": "medium",
        "breakdown": {
            "severity": 20,
            "alert_volume": 0,
            "threat_intelligence": 0,
            "mitre": 3,
        },
    },
    "alerts": [],
    "analyst_notes": [],
    "incident_timeline": [],
}


def test_generate_json_report():
    with patch(
        "reporting.report_generator.build_incident_report",
        return_value=SAMPLE_REPORT,
    ):
        result = generate_json_report(1)

    assert isinstance(result, bytes)
    assert b"Encoded PowerShell Execution" in result
    assert b"risk_assessment" in result


def test_generate_pdf_report():
    with patch(
        "reporting.report_generator.build_incident_report",
        return_value=SAMPLE_REPORT,
    ):
        result = generate_pdf_report(1)

    assert isinstance(result, bytes)
    assert result.startswith(b"%PDF-")


def test_json_report_contains_incident_status():
    with patch(
        "reporting.report_generator.build_incident_report",
        return_value=SAMPLE_REPORT,
    ):
        result = generate_json_report(1)

    assert b'"status": "open"' in result

def make_report_with_alert(behavioral_context=None):
    """Create a report containing one alert and its evidence."""

    report = {
        **SAMPLE_REPORT,
        "alerts": [
            {
                "id": 18,
                "rule_id": "TL-004",
                "rule_name": "Suspicious Multi-Stage Activity",
                "severity": "critical",
                "description": "Synthetic multi-stage attack sequence.",
                "username": "analyst",
                "source_ip": "192.0.2.55",
                "destination_ip": "198.51.100.25",
                "process": "powershell.exe",
                "command_line": "powershell.exe -EncodedCommand TEST",
                "mitre": {
                    "tactic": "Credential Access, Execution",
                    "technique_id": "T1110, T1059.001",
                    "technique": "Brute Force, PowerShell",
                },
                "threat_intelligence": {},
                "behavioral_context": behavioral_context,
                "evidence_event_count": 8,
                "evidence_events": [
                    {
                        "id": i,
                        "timestamp": f"2026-11-25T10:{i:02d}:00Z",
                        "event_type": "authentication",
                        "source": "synthetic",
                        "host": "WORKSTATION-02",
                        "username": "analyst",
                        "source_ip": "192.0.2.55",
                        "destination_ip": None,
                        "process": None,
                        "command_line": None,
                        "status": "failed",
                        "raw_event": {"synthetic": True},
                    }
                    for i in range(1, 9)
                ],
                "created_at": "2026-11-25T10:12:00Z",
            }
        ],
    }

    return report


def test_json_report_preserves_behavioral_context_and_evidence():
    import json

    behavioral_context = {
        "time_window_minutes": 60,
        "correlation_reason": "All four stages occurred in sequence.",
        "sequence": [
            "repeated_failed_logins",
            "successful_login",
            "encoded_powershell",
            "outbound_network_connection",
        ],
    }

    report = make_report_with_alert(behavioral_context)

    with patch(
        "reporting.report_generator.build_incident_report",
        return_value=report,
    ):
        result = generate_json_report(1)

    decoded = json.loads(result.decode("utf-8"))
    alert = decoded["alerts"][0]

    assert alert["rule_id"] == "TL-004"
    assert alert["behavioral_context"] == behavioral_context
    assert alert["evidence_event_count"] == 8
    assert len(alert["evidence_events"]) == 8


def test_pdf_report_generates_with_behavioral_context():
    behavioral_context = {
        "time_window_minutes": 60,
        "correlation_reason": "Four stages correlated within 60 minutes.",
        "sequence": [
            "repeated_failed_logins",
            "successful_login",
            "encoded_powershell",
            "outbound_network_connection",
        ],
    }

    report = make_report_with_alert(behavioral_context)

    with patch(
        "reporting.report_generator.build_incident_report",
        return_value=report,
    ):
        result = generate_pdf_report(1)

    assert isinstance(result, bytes)
    assert result.startswith(b"%PDF-")


def test_pdf_report_generates_without_behavioral_context():
    report = make_report_with_alert()

    with patch(
        "reporting.report_generator.build_incident_report",
        return_value=report,
    ):
        result = generate_pdf_report(1)

    assert isinstance(result, bytes)
    assert result.startswith(b"%PDF-")
