"""
Generate an executive summary.
"""

from detections.risk_score import get_risk_level


# Build a short summary of the analysis
def generate_summary(packet_count,
                     connection_count,
                     alert_summary,
                     risk_score):

    summary = [
        f"Packets Analysed: {packet_count:,}",
        f"Connections Identified: {connection_count:,}",
        f"High Severity Alerts: {alert_summary['HIGH']}",
        f"Medium Severity Alerts: {alert_summary['MEDIUM']}",
        f"Low Severity Alerts: {alert_summary['LOW']}",
        f"Overall Risk Score: {risk_score}/100",
        f"Overall Risk Level: {get_risk_level(risk_score)}"
    ]

    # One line per item
    return "\n".join(summary)
