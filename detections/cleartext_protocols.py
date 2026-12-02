"""
Detect cleartext protocols.
"""

# Protocols that send data without encryption
CLEAR_TEXT_PORTS = {
    21: "FTP",
    23: "Telnet",
    80: "HTTP"
}

# Packets needed after the SYN before it counts as real use
MIN_DATA_PACKETS = 3


# Find hosts using unencrypted protocols
def detect_cleartext_protocols(connections):

    # One alert per host and protocol, not per connection
    grouped = {}

    for connection in connections:

        port = connection["port"]

        # Skip encrypted or unknown traffic
        if port not in CLEAR_TEXT_PORTS:
            continue

        # Skip scan probes that never exchanged any data
        if connection["packets"] - connection.get("syns", 0) < MIN_DATA_PACKETS:
            continue

        key = (connection["src"], port)

        # Create the alert the first time a host uses the protocol
        if key not in grouped:
            grouped[key] = {
                "severity": "MEDIUM",
                "type": "Cleartext Protocol",
                "protocol": CLEAR_TEXT_PORTS[port],
                "source": connection["src"],
                "port": port,
                "destinations": 0
            }

        # Count how many places the host sent it to
        grouped[key]["destinations"] += 1

    return list(grouped.values())