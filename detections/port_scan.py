"""
Detect potential port scanning activity.
"""

# Ports needed before it counts as a scan
PORT_THRESHOLD = 10

# Ports from here up are given out for replies, so are skipped for UDP
EPHEMERAL_PORT_START = 32768

# Most packets a single UDP probe would send
MAX_UDP_PROBE_PACKETS = 3


# Check if a connection looks like a scan attempt
def is_attempt(connection):

    # TCP attempts start with a SYN
    if connection["protocol"] == "TCP":
        return connection.get("syns", 0) > 0

    # UDP probes are a few packets to a normal service port
    if connection["protocol"] == "UDP":
        return (
            connection["port"] is not None
            and connection["port"] < EPHEMERAL_PORT_START
            and connection["packets"] <= MAX_UDP_PROBE_PACKETS
        )

    return False


# Find hosts trying to connect to lots of ports
def detect_port_scans(connections):

    alerts = []

    # Store the ports each source tried on each destination, per protocol
    scan_tracker = {}

    for connection in connections:

        if not is_attempt(connection):
            continue

        key = (connection["src"], connection["dst"], connection["protocol"])

        if key not in scan_tracker:
            scan_tracker[key] = set()

        scan_tracker[key].add(connection["port"])

    # Raise an alert when too many ports were tried
    for (source, destination, protocol), ports in scan_tracker.items():

        if len(ports) >= PORT_THRESHOLD:

            alerts.append({
                "severity": "HIGH",
                "type": "Port Scan",
                "protocol": protocol,
                "source": source,
                "destination": destination,
                "ports": len(ports)
            })

    return alerts
