from detections.brute_force import detect_brute_force
from detections.cleartext_protocols import detect_cleartext_protocols
from detections.unusual_ports import detect_unusual_ports
from detections.risk_score import calculate_risk_score, get_risk_level


# Build a test connection
def make_connection(src, dst, port, packets=1, syns=0):
    return {"src": src, "dst": dst, "protocol": "TCP", "port": port,
            "packets": packets, "bytes": 60, "syns": syns}


# Many separate SSH attempts are flagged
def test_brute_force_detected():
    alerts = detect_brute_force([make_connection("10.0.0.5", "10.0.0.1", 22, 120, 25)])

    assert len(alerts) == 1
    assert alerts[0]["protocol"] == "SSH"
    assert alerts[0]["attempts"] == 25


# One long SSH session is not brute force
def test_single_session_ignored():
    assert detect_brute_force([make_connection("10.0.0.5", "10.0.0.1", 22, 500, 1)]) == []


# HTTP to many sites from one host gives one alert
def test_cleartext_grouped():
    connections = [
        make_connection("192.168.1.10", f"93.184.216.{n}", 80, 10, 1)
        for n in range(15)
    ]

    alerts = detect_cleartext_protocols(connections)

    assert len(alerts) == 1
    assert alerts[0]["destinations"] == 15


# Scan probes to cleartext ports are not real use
def test_cleartext_scan_probes_ignored():
    connections = [
        make_connection("192.168.1.10", "192.168.1.1", 21, 1, 1),
        make_connection("192.168.1.10", "192.168.1.1", 23, 2, 2),
        make_connection("192.168.1.10", "192.168.1.1", 80, 2, 1)
    ]

    assert detect_cleartext_protocols(connections) == []


# Traffic already flowing when the capture started still counts
def test_cleartext_without_syn():
    alerts = detect_cleartext_protocols([make_connection("192.168.1.10", "192.168.1.1", 80, 6, 0)])

    assert alerts[0]["protocol"] == "HTTP"


# Known suspicious ports are flagged
def test_unusual_port():
    alerts = detect_unusual_ports([make_connection("10.0.0.5", "10.0.0.1", 4444)])

    assert alerts[0]["type"] == "Unusual Port"


# Score is capped at 100
def test_risk_score_cap():
    alerts = [{"severity": "HIGH"}] * 10

    assert calculate_risk_score(alerts) == 100


# Scores map to the right risk level
def test_risk_levels():
    assert get_risk_level(80) == "HIGH"
    assert get_risk_level(30) == "MEDIUM"
    assert get_risk_level(10) == "LOW"