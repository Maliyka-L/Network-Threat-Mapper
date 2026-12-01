"""
Port analysis functions.
"""


# Count connections for each destination port
def get_top_ports(connections):

    ports = {}

    for connection in connections:

        port = connection["port"]

        # Skip traffic without a port, such as ICMP
        if port is None:
            continue

        if port not in ports:
            ports[port] = 0

        ports[port] += 1

    # Most used ports first
    return sorted(
        ports.items(),
        key=lambda item: item[1],
        reverse=True
    )