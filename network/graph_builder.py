"""
Build network graph data.
"""


def build_graph(connections):

    nodes = set()
    edges = []

    for connection in connections:

        source = connection["src"]
        destination = connection["dst"]

        nodes.add(source)
        nodes.add(destination)

        edges.append({
            "source": source,
            "target": destination,
            "packets": connection["packets"]
        })

    return {
        "nodes": sorted(list(nodes)),
        "edges": edges
    }