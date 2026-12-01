from scapy.all import Ether, IP, TCP, UDP, ICMP

from parser.connection_extractor import extract_connections


# Packets are grouped into connections
def test_grouping():
    packets = [
        Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(dport=22),
        Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(dport=22),
        Ether() / IP(src="10.0.0.1", dst="8.8.8.8") / UDP(dport=53),
        Ether() / IP(src="10.0.0.3", dst="10.0.0.1") / ICMP()
    ]

    connections = extract_connections(packets)

    assert len(connections) == 3
    assert connections[0]["port"] == 22
    assert connections[0]["packets"] == 2
    assert connections[0]["protocol"] == "TCP"


# Packets without an IP layer are skipped
def test_non_ip_skipped():
    assert extract_connections([Ether()]) == []


# Only SYN packets without ACK count as connection attempts
def test_syn_count():
    packets = [
        Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(dport=22, flags="S"),
        Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(dport=22, flags="A"),
        Ether() / IP(src="10.0.0.2", dst="10.0.0.1") / TCP(dport=50000, flags="SA")
    ]

    connections = extract_connections(packets)

    attempt = [c for c in connections if c["port"] == 22][0]
    reply = [c for c in connections if c["port"] == 50000][0]

    assert attempt["syns"] == 1
    assert reply["syns"] == 0


# Each connection attempt keeps its start time
def test_syn_times():
    first = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(dport=443, flags="S")
    second = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(dport=443, flags="S")
    first.time = 100
    second.time = 160

    connections = extract_connections([first, second])

    assert connections[0]["syn_times"] == [100.0, 160.0]
