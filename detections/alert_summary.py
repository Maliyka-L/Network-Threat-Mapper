"""
Alert summary functions.
"""


# Count alerts by severity
def get_alert_summary(alerts):

    summary = {
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0
    }

    # Add each alert to its severity count
    for alert in alerts:

        severity = alert["severity"]

        if severity in summary:
            summary[severity] += 1

    return summary