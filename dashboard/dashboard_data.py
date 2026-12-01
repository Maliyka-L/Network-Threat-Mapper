"""
Dashboard data builder.
"""

from detections.risk_score import get_risk_level


# Pick out the values shown on the dashboard cards
def build_dashboard_data(findings):

    risk_score = findings["risk_score"]

    return {
        "risk_score": risk_score,
        "risk_level": get_risk_level(risk_score),
        "packets": findings["packet_count"],
        "connections": findings["connection_count"],
        "alerts": len(findings["alerts"]),
        "protocol_stats": findings.get("protocol_stats", {})
    }
