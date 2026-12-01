"""
Groups packets into connections.
"""

from scapy.all import IP, IPv6, TCP, UDP, ICMP


SYN = 0x02
ACK = 0x10


# Build a list of connections from packets
def extract_connections(packets):

    # Store connections by source, destination, protocol and port
    connections = {}

    for packet in packets:

        # Get the IP layer, skipping packets without one
        if packet.haslayer(IP):
            layer = packet[IP]
        elif packet.haslayer(IPv6):
            layer = packet[IPv6]
        else:
            continue

        syn = False

        # Work out the protocol and destination port
        if packet.haslayer(TCP):
            protocol = "TCP"
            port = packet[TCP].dport
            flags = int(packet[TCP].flags)
            syn = bool(flags & SYN) and not flags & ACK
        elif packet.haslayer(UDP):
            protocol = "UDP"
            port = packet[UDP].dport
        elif packet.haslayer(ICMP):
            protocol = "ICMP"
            port = None
        else:
            protocol = "OTHER"
            port = None

        key = (layer.src, layer.dst, protocol, port)

        # Add a new connection the first time it's seen
        if key not in connections:
            connections[key] = {
                "src": layer.src,
                "dst": layer.dst,
                "protocol": protocol,
                "port": port,
                "packets": 0,
                "bytes": 0,
                "syns": 0,
                "syn_times": []
            }

        # Count packets, bytes and new connection attempts
        connections[key]["packets"] += 1
        connections[key]["bytes"] += len(packet)

        # Record when each new connection attempt started
        if syn:
            connections[key]["syns"] += 1
            connections[key]["syn_times"].append(float(packet.time))

    # Busiest connections first
    return sorted(
        connections.values(),
        key=lambda c: c["packets"],
        reverse=True
    )
