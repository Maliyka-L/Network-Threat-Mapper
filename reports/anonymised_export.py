"""
Anonymise exported findings.
"""

from utils.anonymiser import Anonymiser


def anonymise_alerts(alerts):

    anonymiser = Anonymiser()

    cleaned_alerts = []

    for alert in alerts:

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