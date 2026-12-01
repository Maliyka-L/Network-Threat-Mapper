"""
Generate a network graph image.
"""

import os
import networkx as nx
import matplotlib.pyplot as plt


# Draw the network graph and save it as an image
def generate_graph_image(graph):

    # Make the reports folder if it doesn't exist
    os.makedirs("reports", exist_ok=True)

    # Build the graph in NetworkX
    network = nx.Graph()

    for node in graph["nodes"]:
        network.add_node(node)

    for edge in graph["edges"]:
        network.add_edge(
            edge["source"],
            edge["target"]
        )

    # Draw without labels so no IP addresses show
    plt.figure(figsize=(10, 8))

    nx.draw_networkx(
        network,
        with_labels=False,
        node_size=100,
        font_size=8
    )

    # Save the image and free up memory
    output_file = "reports/network_graph.png"

    plt.savefig(
        output_file,
        bbox_inches="tight"
    )

    plt.close()

    return output_file