from scapy.all import IP, UDP, DNS, DNSQR

from parser.dns_extractor import extract_dns_queries


# Build a DNS packet the same way it would be read from a capture
def make_packet(name, port=53, response=0):
    packet = (
        IP(src="192.168.1.10", dst="1.1.1.1")
        / UDP(sport=50000, dport=port)
        / DNS(rd=1, qr=response, qd=DNSQR(qname=name))
    )

    return IP(bytes(packet))


# Lookups are extracted with a clean domain name
def test_query_extracted():
    queries = extract_dns_queries([make_packet("WWW.Example.COM")])

    assert queries == [{"src": "192.168.1.10", "domain": "www.example.com"}]


# Answers and multicast DNS are skipped
def test_answers_and_mdns_skipped():
    packets = [
        make_packet("example.com", response=1),
        make_packet("printer.local", port=5353)
    ]

    assert extract_dns_queries(packets) == []
