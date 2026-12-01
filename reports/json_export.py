"""
Export analysis findings to JSON.
"""

import json
import os


# Save the findings as JSON
def export_json(results, output_file="reports/findings.json"):

    # Make the reports folder if it doesn't exist
    os.makedirs("reports", exist_ok=True)

    with open(output_file, "w", encoding="utf-8") as file:

        json.dump(
            results,
            file,
            indent=4
        )

    return output_file