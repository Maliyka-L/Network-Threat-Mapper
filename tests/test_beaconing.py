from detections.beaconing import detect_beaconing


# Build a test connection with attempts at the given times
def make_connection(times):
    return {"src": "192.168.1.10", "dst": "203.0.113.5", "protocol": "TCP",
            "port": 443, "packets": len(times), "bytes": 600,
            "syns": len(times), "syn_times": times}


# Connections every 60 seconds are flagged
def test_regular_beacon():
    alerts = detect_beaconing([make_connection([0, 60, 120, 180, 240, 300])])

    assert len(alerts) == 1
    assert alerts[0]["interval"] == 60
    assert alerts[0]["connections"] == 6


# A small amount of jitter is still a beacon
def test_beacon_with_jitter():
    alerts = detect_beaconing([make_connection([0, 58, 121, 179, 241, 300])])

    assert len(alerts) == 1


# Random timing is normal browsing
def test_random_timing():
    assert detect_beaconing([make_connection([0, 5, 90, 100, 400, 410])]) == []


# Too few connections to tell
def test_too_few_connections():
    assert detect_beaconing([make_connection([0, 60, 120])]) == []


# Very fast repeats are busy traffic, not a timer
def test_fast_traffic_ignored():
    assert detect_beaconing([make_connection([0, 1, 2, 3, 4, 5])]) == []
