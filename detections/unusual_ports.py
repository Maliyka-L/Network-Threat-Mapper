"""
Detect unusual port usage.
"""

from config import SUSPICIOUS_PORTS


# Find traffic to known suspicious ports
def detect_unusual_ports(connections):

    alerts = []

    for connection in connections:

        port = connection["port"]

        # Raise a low alert for each match
        if port in SUSPICIOUS_PORTS:

            alerts.append({
                "severity": "LOW",
                "type": "Unusual Port",
                "source": connection["src"],
                "destination": connection["dst"],
                "port": port
            })

    return alerts
