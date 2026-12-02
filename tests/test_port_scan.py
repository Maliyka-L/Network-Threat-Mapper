from detections.port_scan import detect_port_scans


# Build a test connection
def make_connection(src, dst, port, syns=0, protocol="TCP", packets=1):
    return {"src": src, "dst": dst, "protocol": protocol, "port": port,
            "packets": packets, "bytes": 60, "syns": syns}


# Connection attempts to many ports are flagged
def test_scan_detected():
    connections = [
        make_connection("10.0.0.5", "10.0.0.1", port, 1)
        for port in range(20, 35)
    ]

    alerts = detect_port_scans(connections)

    assert len(alerts) == 1
    assert alerts[0]["source"] == "10.0.0.5"
    assert alerts[0]["ports"] == 15
    assert alerts[0]["protocol"] == "TCP"


# Replies to many ephemeral ports are not a scan
def test_replies_ignored():
    connections = [
        make_connection("8.8.8.8", "192.168.1.10", port, 0)
        for port in range(50000, 50157)
    ]

    assert detect_port_scans(connections) == []


# A few ports is normal traffic
def test_below_threshold():
    connections = [
        make_connection("10.0.0.5", "10.0.0.1", port, 1)
        for port in (80, 443, 22)
    ]

    assert detect_port_scans(connections) == []


# Small UDP probes to many service ports are flagged
def test_udp_scan_detected():
    connections = [
        make_connection("10.0.0.5", "10.0.0.1", port, protocol="UDP")
        for port in (53, 67, 69, 123, 137, 161, 500, 514, 1900, 5060, 11211)
    ]

    alerts = detect_port_scans(connections)

    assert len(alerts) == 1
    assert alerts[0]["protocol"] == "UDP"
    assert alerts[0]["ports"] == 11


# UDP replies to ephemeral ports are not a scan
def test_udp_replies_ignored():
    connections = [
        make_connection("1.1.1.1", "192.168.1.10", port, protocol="UDP")
        for port in range(50000, 50020)
    ]

    assert detect_port_scans(connections) == []


# Busy UDP streams are not probes
def test_udp_streams_ignored():
    connections = [
        make_connection("10.0.0.5", "10.0.0.1", port, protocol="UDP", packets=500)
        for port in range(1000, 1015)
    ]

    assert detect_port_scans(connections) == []
