"""
Extracts DNS queries from packets.
"""

from scapy.all import IP, IPv6, UDP, TCP, DNS, DNSQR

DNS_PORT = 53


# Build a list of DNS lookups from packets
def extract_dns_queries(packets):

    queries = []

    for packet in packets:

        # Get the destination port, skipping packets without one
        if packet.haslayer(UDP):
            port = packet[UDP].dport
        elif packet.haslayer(TCP):
            port = packet[TCP].dport
        else:
            continue

        # Skip multicast DNS, LLMNR and other non-standard ports
        if port != DNS_PORT:
            continue

        # Only look at DNS questions, not answers
        dns = packet.getlayer(DNS)

        if dns is None or dns.qr != 0 or not packet.haslayer(DNSQR):
            continue

        # Get the address that made the lookup
        if packet.haslayer(IP):
            source = packet[IP].src
        elif packet.haslayer(IPv6):
            source = packet[IPv6].src
        else:
            continue

        name = packet[DNSQR].qname

        if isinstance(name, bytes):
            name = name.decode("utf-8", errors="ignore")

        queries.append({
            "src": source,
            "domain": name.rstrip(".").lower()
        })

    return queries