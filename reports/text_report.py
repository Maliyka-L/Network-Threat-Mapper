"""
Generate text reports.
"""

import os


# Save the executive summary as a text file
def save_text_report(summary, output_file="reports/executive_summary.txt"):

    # Make the reports folder if it doesn't exist
    os.makedirs(os.path.dirname(output_file), exist_ok=True)

    with open(output_file, "w", encoding="utf-8") as file:
        file.write(summary)

    return output_file
