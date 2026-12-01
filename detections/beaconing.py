"""
Detect beaconing activity.
"""

from statistics import mean, pstdev

# Connections needed before a pattern is checked
MIN_CONNECTIONS = 5

# Shortest gap in seconds, so normal busy traffic is ignored
MIN_INTERVAL = 10

# How much the gaps can vary (0.2 means 20%)
MAX_JITTER = 0.2


# Find hosts connecting to the same place on a regular timer
def detect_beaconing(connections):

    alerts = []

    for connection in connections:

        times = sorted(connection.get("syn_times", []))

        if len(times) < MIN_CONNECTIONS:
            continue

        # Time between each connection and the next
        gaps = [later - earlier for earlier, later in zip(times, times[1:])]

        average = mean(gaps)

        if average < MIN_INTERVAL:
            continue

        # Low variation means the connections are on a timer
        jitter = pstdev(gaps) / average

        if jitter <= MAX_JITTER:

            alerts.append({
                "severity": "MEDIUM",
                "type": "Beaconing",
                "source": connection["src"],
                "destination": connection["dst"],
                "port": connection["port"],
                "connections": len(times),
                "interval": round(average),
                "jitter": round(jitter, 2)
            })

    return alerts
