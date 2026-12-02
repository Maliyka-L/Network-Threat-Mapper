"""
Export alerts in ThreatHunter SIEM's alert format.
"""

import json
import os
from datetime import datetime

# Alert type names used by the SIEM
SIEM_TYPES = {
    "Port Scan": "port_scan",
    "Brute Force": "brute_force",
    "Beaconing": "beaconing",
    "Suspicious DNS": "suspicious_dns",
    "Cleartext Protocol": "cleartext_protocol",
    "Unusual Port": "unusual_port"
}

# Alerts where the address to investigate is the destination
DESTINATION_TYPES = {"Beaconing", "Unusual Port"}


# Describe an alert in one sentence
def describe(alert):

    alert_type = alert["type"]

    if alert_type == "Port Scan":
        return (
            f"{alert.get('protocol', 'TCP')} connection attempts to "
            f"{alert['ports']} ports on {alert['destination']}."
        )

    if alert_type == "Brute Force":
        return (
            f"{alert['attempts']} {alert['protocol']} connection attempts "
            f"to {alert['destination']}."
        )

    if alert_type == "Beaconing":
        return (
            f"{alert['connections']} connections from {alert['source']} "
            f"to port {alert['port']} every {alert['interval']} seconds."
        )

    if alert_type == "Suspicious DNS":
        return f"{alert['reason']}: {alert['example']}"

    if alert_type == "Cleartext Protocol":
        return f"{alert['protocol']} traffic to {alert['destinations']} destinations."

    return f"Traffic from {alert['source']} on port {alert['port']}."


# Convert one alert to the SIEM format
def to_siem_alert(alert, time):

    if alert["type"] in DESTINATION_TYPES:
        ip = alert.get("destination", "")
    else:
        ip = alert.get("source", "")

    return {
        "source": "network_threat_mapper",
        "time": time,
        "ip": ip,
        "type": SIEM_TYPES.get(alert["type"], "network_alert"),
        "severity": alert["severity"].lower(),
        "reason": describe(alert),
        "title": alert["type"],
        "mitre": alert.get("mitre_id", "")
    }


# Save alerts for ThreatHunter SIEM to read
def export_siem_alerts(alerts, capture_start=None,
                       output_file="reports/siem_alerts.json"):

    os.makedirs(os.path.dirname(output_file), exist_ok=True)

    # Use the start of the capture as the alert time
    if capture_start is not None:
        time = datetime.fromtimestamp(float(capture_start)).strftime("%Y-%m-%d %H:%M:%S")
    else:
        time = ""

    siem_alerts = [to_siem_alert(alert, time) for alert in alerts]

    with open(output_file, "w", encoding="utf-8") as file:
        json.dump(siem_alerts, file, indent=4)

    return output_file
