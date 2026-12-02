import json

from reports.siem_export import export_siem_alerts, to_siem_alert


# Port scans point the SIEM at the scanning host
def test_port_scan_format():
    alert = {"severity": "HIGH", "type": "Port Scan", "source": "10.0.0.5",
             "destination": "10.0.0.1", "ports": 15, "mitre_id": "T1046"}

    siem_alert = to_siem_alert(alert, "2026-12-01 10:00:00")

    assert siem_alert["source"] == "network_threat_mapper"
    assert siem_alert["ip"] == "10.0.0.5"
    assert siem_alert["type"] == "port_scan"
    assert siem_alert["severity"] == "high"
    assert siem_alert["mitre"] == "T1046"


# Beaconing points the SIEM at the server being contacted
def test_beaconing_uses_destination():
    alert = {"severity": "MEDIUM", "type": "Beaconing", "source": "192.168.1.10",
             "destination": "203.0.113.5", "port": 443, "connections": 6,
             "interval": 60, "mitre_id": "T1071"}

    assert to_siem_alert(alert, "")["ip"] == "203.0.113.5"


# Alerts are saved as a JSON list
def test_export_file(tmp_path):
    alert = {"severity": "LOW", "type": "Unusual Port", "source": "10.0.0.5",
             "destination": "10.0.0.9", "port": 4444, "mitre_id": "T1571"}

    output_file = export_siem_alerts([alert], 0, str(tmp_path / "siem_alerts.json"))

    with open(output_file, encoding="utf-8") as file:
        saved = json.load(file)

    assert len(saved) == 1
    assert saved[0]["type"] == "unusual_port"
