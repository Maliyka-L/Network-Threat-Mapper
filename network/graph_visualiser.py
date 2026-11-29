"""
Generate a network graph image.
"""

import os
import networkx as nx
import matplotlib.pyplot as plt


def generate_graph_image(graph):

    os.makedirs("reports", exist_ok=True)

    network = nx.Graph()

    for node in graph["nodes"]:
        network.add_node(node)

    for edge in graph["edges"]:
        network.add_edge(
            edge["source"],
            edge["target"]
        )

    plt.figure(figsize=(10, 8))

    nx.draw_networkx(
        network,
        with_labels=False,
        node_size=100,
        font_size=8
    )

    output_file = "reports/network_graph.png"

    plt.savefig(
        output_file,
        bbox_inches="tight"
    )

    plt.close()

    return output_file