"""
Build network graph data.
"""


# Turn connections into nodes and edges
def build_graph(connections):

    # Use a set so each host is only added once
    nodes = set()
    edges = []

    for connection in connections:

        source = connection["src"]
        destination = connection["dst"]

        nodes.add(source)
        nodes.add(destination)

        # Link the two hosts and keep the packet count
        edges.append({
            "source": source,
            "target": destination,
            "packets": connection["packets"]
        })

    # Sort the nodes so the output is the same each run
    return {
        "nodes": sorted(list(nodes)),
        "edges": edges
    }