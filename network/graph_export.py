"""
Export graph data.
"""

import json
import os


# Save the graph data as JSON
def export_graph(graph, output_file="reports/network_graph.json"):

    # Make the reports folder if it doesn't exist
    os.makedirs("reports", exist_ok=True)

    with open(output_file, "w", encoding="utf-8") as file:
        json.dump(graph, file, indent=4)

    return output_file