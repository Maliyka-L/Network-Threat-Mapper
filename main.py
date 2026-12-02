"""
Network Threat Mapper.

Entry point for the application.
"""

import argparse

from parser.pcap_loader import load_pcap
from parser.connection_extractor import extract_connections
from parser.statistics import get_protocol_statistics
from parser.host_classifier import classify_host
from parser.top_talkers import get_top_talkers
from parser.port_analysis import get_top_ports
from parser.dns_extractor import extract_dns_queries

from detections.unusual_ports import detect_unusual_ports
from detections.cleartext_protocols import detect_cleartext_protocols
from detections.port_scan import detect_port_scans
from detections.brute_force import detect_brute_force
from detections.beaconing import detect_beaconing
from detections.suspicious_dns import detect_suspicious_dns
from detections.mitre_mapping import add_mitre_mappings
from detections.alert_summary import get_alert_summary
from detections.risk_score import calculate_risk_score, get_risk_level

from reports.anonymised_export import anonymise_alerts
from reports.json_export import export_json
from reports.executive_summary import generate_summary
from reports.text_report import save_text_report
from reports.siem_export import export_siem_alerts

from network.graph_builder import build_graph
from network.graph_export import export_graph
from network.graph_visualiser import generate_graph_image

from utils.anonymiser import Anonymiser

# Alerts shown on screen before the rest go to the report
MAX_ALERTS_SHOWN = 10


# Read the command line options
def get_arguments():

    arg_parser = argparse.ArgumentParser(
        description="Analyse a packet capture for network threats."
    )

    arg_parser.add_argument(
        "pcap_file",
        help="Path to a .pcap or .pcapng file"
    )

    arg_parser.add_argument(
        "--anonymise",
        action="store_true",
        help="Replace real IP addresses with labels such as HOST-1"
    )

    arg_parser.add_argument(
        "--top",
        type=int,
        default=10,
        help="Number of connections to show (default 10)"
    )

    return arg_parser.parse_args()


# Print a section heading
def print_heading(title):

    print(title)
    print("-" * 25)


# Display connections as a table
def print_connections(connections):

    print(
        f"{'Source':<28} "
        f"{'Destination':<28} "
        f"{'Protocol':<9} "
        f"{'Port':<7} "
        f"{'Packets':>8} "
        f"{'Bytes':>10}"
    )

    print("-" * 95)

    for connection in connections:

        port = (
            connection["port"]
            if connection["port"] is not None
            else "-"
        )

        print(
            f"{connection['src']:<28} "
            f"{connection['dst']:<28} "
            f"{connection['protocol']:<9} "
            f"{str(port):<7} "
            f"{connection['packets']:>8} "
            f"{connection['bytes']:>10}"
        )


# Display one alert on a single line
def format_alert(alert):

    mitre = f"{alert['mitre_id']} ({alert['mitre_name']})"

    if alert["type"] == "Port Scan":
        detail = (
            f"{alert['protocol']} Port Scan | {alert['source']} -> "
            f"{alert['destination']} ({alert['ports']} ports)"
        )

    elif alert["type"] == "Brute Force":
        detail = (
            f"{alert['protocol']} brute force | {alert['source']} -> "
            f"{alert['destination']} ({alert['attempts']} attempts)"
        )

    elif alert["type"] == "Beaconing":
        detail = (
            f"Beaconing | {alert['source']} -> {alert['destination']}:"
            f"{alert['port']} (every {alert['interval']}s, "
            f"{alert['connections']} connections)"
        )

    elif alert["type"] == "Suspicious DNS":
        detail = (
            f"Suspicious DNS | {alert['source']} -> {alert['domain']} "
            f"({alert['reason']})"
        )

    elif alert["type"] == "Cleartext Protocol":
        detail = (
            f"{alert['protocol']} traffic | {alert['source']} "
            f"({alert['destinations']} destinations)"
        )

    else:
        detail = (
            f"{alert['type']} {alert['port']} | {alert['source']} -> "
            f"{alert['destination']}"
        )

    return f"[{alert['severity']}] {detail} | MITRE: {mitre}"


def main():

    args = get_arguments()

    # One anonymiser so labels match everywhere
    anonymiser = Anonymiser()

    # Hide real addresses on screen if asked
    def show(address):
        return anonymiser.ip(address) if args.anonymise else address

    # Load packets from the capture
    packets = load_pcap(args.pcap_file)

    print(f"Loaded {len(packets)} packets")

    # Group packets into connections
    connections = extract_connections(packets)

    print(f"Found {len(connections)} connections\n")

    # Calculate protocol statistics
    protocol_stats = get_protocol_statistics(connections)

    print_heading("Protocol Statistics")

    for protocol, count in protocol_stats.items():
        print(f"{protocol}: {count:,} packets")

    print()

    # Count internal and external hosts
    internal_hosts = set()
    external_hosts = set()

    for connection in connections:

        for host in (connection["src"], connection["dst"]):

            if classify_host(host) == "INTERNAL":
                internal_hosts.add(host)
            else:
                external_hosts.add(host)

    print_heading("Host Summary")
    print(f"Internal Hosts: {len(internal_hosts)}")
    print(f"External Hosts: {len(external_hosts)}")
    print()

    # Identify the hosts generating the most traffic
    print_heading("Top Talkers")

    for host, packet_count in get_top_talkers(connections)[:5]:
        print(f"{show(host)}: {packet_count:,} packets")

    print()

    # Analyse most common ports
    print_heading("Top Ports")

    for port, count in get_top_ports(connections)[:5]:
        print(f"{port}: {count} connections")

    print()

    # Run threat detections
    alerts = []
    alerts.extend(detect_unusual_ports(connections))
    alerts.extend(detect_cleartext_protocols(connections))
    alerts.extend(detect_port_scans(connections))
    alerts.extend(detect_brute_force(connections))
    alerts.extend(detect_beaconing(connections))
    alerts.extend(detect_suspicious_dns(extract_dns_queries(packets)))

    alerts = add_mitre_mappings(alerts)

    # Exports are always anonymised
    safe_alerts = anonymise_alerts(alerts, anonymiser)
    display_alerts = safe_alerts if args.anonymise else alerts

    print_heading("Threat Alerts")

    if not alerts:
        print("No threats detected")

    for alert in display_alerts[:MAX_ALERTS_SHOWN]:
        print(format_alert(alert))

    if len(alerts) > MAX_ALERTS_SHOWN:
        print(f"... and {len(alerts) - MAX_ALERTS_SHOWN} more in the JSON report")

    print()

    summary = get_alert_summary(alerts)

    # Count alerts by severity
    print_heading("Alert Summary")
    print(f"HIGH: {summary['HIGH']}")
    print(f"MEDIUM: {summary['MEDIUM']}")
    print(f"LOW: {summary['LOW']}")
    print()

    # Calculate risk score
    risk_score = calculate_risk_score(alerts)

    print_heading("Risk Score")
    print(f"Score: {risk_score}/100")
    print(f"Risk Level: {get_risk_level(risk_score)}")
    print()

    # Export findings for the dashboard
    report_data = {
        "packet_count": len(packets),
        "connection_count": len(connections),
        "protocol_stats": protocol_stats,
        "alerts": safe_alerts,
        "alert_summary": summary,
        "risk_score": risk_score
    }

    output_file = export_json(report_data)

    # Export real addresses for threat intelligence in the SIEM
    capture_start = packets[0].time if len(packets) else None
    siem_file = export_siem_alerts(alerts, capture_start)

    print_heading("Export")
    print(f"JSON report saved: {output_file}")
    print(f"SIEM alerts saved: {siem_file}")
    print()

    # Create and save the executive summary
    executive_summary = generate_summary(
        len(packets),
        len(connections),
        summary,
        risk_score
    )

    print_heading("Executive Summary")
    print(executive_summary)
    print()

    report_file = save_text_report(executive_summary)

    print_heading("Report Export")
    print(f"Text report saved: {report_file}")
    print()

    # Build the network graph, anonymised if asked
    if args.anonymise:
        graph_connections = [anonymiser.connection(c) for c in connections]
    else:
        graph_connections = connections

    graph = build_graph(graph_connections)
    graph_file = export_graph(graph)
    graph_image = generate_graph_image(graph)

    print_heading("Network Graph")
    print(f"Nodes: {len(graph['nodes'])}")
    print(f"Edges: {len(graph['edges'])}")
    print(f"Graph saved: {graph_file}")
    print(f"Image saved: {graph_image}")
    print()

    # Display connection table
    top_connections = graph_connections[:args.top]

    print_connections(top_connections)


if __name__ == "__main__":
    main()
