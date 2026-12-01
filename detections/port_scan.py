"""
Detect potential port scanning activity.
"""

# Ports needed before it counts as a scan
PORT_THRESHOLD = 10


# Find hosts trying to connect to lots of ports
def detect_port_scans(connections):

    alerts = []

    # Store the ports each source tried on each destination
    scan_tracker = {}

    for connection in connections:

        # Only count ports the source tried to open a connection to
        if connection.get("syns", 0) == 0:
            continue

        source = connection["src"]
        destination = connection["dst"]

        key = (source, destination)

        if key not in scan_tracker:
            scan_tracker[key] = set()

        scan_tracker[key].add(connection["port"])

    # Raise an alert when too many ports were tried
    for (source, destination), ports in scan_tracker.items():

        if len(ports) >= PORT_THRESHOLD:

            alerts.append({
                "severity": "HIGH",
                "type": "Port Scan",
                "source": source,
                "destination": destination,
                "ports": len(ports)
            })

    return alerts
