from detections.port_scan import detect_port_scans


# Build a test connection
def make_connection(src, dst, port, syns):
    return {"src": src, "dst": dst, "protocol": "TCP", "port": port,
            "packets": 1, "bytes": 60, "syns": syns}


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
