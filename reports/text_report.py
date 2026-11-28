"""
Generate text reports.
"""


def save_text_report(summary, output_file="reports/executive_summary.txt"):

    with open(output_file, "w", encoding="utf-8") as file:
        file.write(summary)

    return output_file