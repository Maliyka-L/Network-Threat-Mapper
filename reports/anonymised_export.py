"""
Anonymise exported findings.
"""

from utils.anonymiser import Anonymiser


# Replace IP addresses in alerts with labels
def anonymise_alerts(alerts, anonymiser=None):

    # Share one anonymiser so labels match across the output
    if anonymiser is None:
        anonymiser = Anonymiser()

    cleaned_alerts = []

    for alert in alerts:

        # Copy the alert so the original isn't changed
        new_alert = dict(alert)

        if "source" in new_alert:
            new_alert["source"] = anonymiser.ip(
                new_alert["source"]
            )

        if "destination" in new_alert:
            new_alert["destination"] = anonymiser.ip(
                new_alert["destination"]
            )

        cleaned_alerts.append(new_alert)

    return cleaned_alerts
