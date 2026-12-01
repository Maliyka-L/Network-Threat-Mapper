"""
Detect possible brute force activity.
"""

# Login services that attackers commonly target
SENSITIVE_PORTS = {
    21: "FTP",
    22: "SSH",
    3389: "RDP"
}

# Attempts needed before an alert is raised
ATTEMPT_THRESHOLD = 10


# Find repeated login attempts to sensitive services
def detect_brute_force(connections):

    alerts = []

    for connection in connections:

        port = connection["port"]

        # Skip anything that isn't a login service
        if port not in SENSITIVE_PORTS:
            continue

        # Each SYN is a separate login connection attempt
        attempts = connection.get("syns", 0)

        # Raise an alert when there are too many attempts
        if attempts >= ATTEMPT_THRESHOLD:

            alerts.append({
                "severity": "HIGH",
                "type": "Brute Force",
                "protocol": SENSITIVE_PORTS[port],
                "source": connection["src"],
                "destination": connection["dst"],
                "port": port,
                "attempts": attempts
            })

    return alerts
