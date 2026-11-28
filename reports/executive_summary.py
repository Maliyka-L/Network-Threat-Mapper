"""
Generate an executive summary.
"""


def generate_summary(packet_count,
                     connection_count,
                     alert_summary,
                     risk_score):

    summary = []

    summary.append(
        f"Packets Analysed: {packet_count:,}"
    )

    summary.append(
        f"Connections Identified: {connection_count:,}"
    )

    summary.append(
        f"High Severity Alerts: {alert_summary['HIGH']}"
    )

    summary.append(
        f"Medium Severity Alerts: {alert_summary['MEDIUM']}"
    )

    summary.append(
        f"Low Severity Alerts: {alert_summary['LOW']}"
    )

    summary.append(
        f"Overall Risk Score: {risk_score}/100"
    )

    if risk_score >= 70:
        summary.append("Overall Risk Level: HIGH")

    elif risk_score >= 30:
        summary.append("Overall Risk Level: MEDIUM")

    else:
        summary.append("Overall Risk Level: LOW")

    return "\n".join(summary)