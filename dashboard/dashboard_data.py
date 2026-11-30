"""
Dashboard data builder.
"""


def build_dashboard_data(
    risk_score,
    packet_count,
    connection_count,
    alert_summary,
    graph
):

    return {
        "risk_score": risk_score,
        "packet_count": packet_count,
        "connection_count": connection_count,
        "high_alerts": alert_summary["HIGH"],
        "medium_alerts": alert_summary["MEDIUM"],
        "low_alerts": alert_summary["LOW"],
        "nodes": len(graph["nodes"]),
        "edges": len(graph["edges"])
    }