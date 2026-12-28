"""Read a packet capture file and list or summarise the packets in it."""

import argparse
import sys
from collections import Counter
from datetime import datetime

from scapy.all import ARP, DNS, ICMP, IP, TCP, UDP, IPv6, PcapReader


def protocol(packet):
    """Return the name of the most specific protocol we recognise."""
    if DNS in packet:
        return "DNS"
    if TCP in packet:
        return "TCP"
    if UDP in packet:
        return "UDP"
    if ICMP in packet:
        return "ICMP"
    if ARP in packet:
        return "ARP"
    return "Other"


def get_addresses(packet):
    """Return the source and destination addresses, or None if there is no IP layer."""
    if IP in packet:
        return packet[IP].src, packet[IP].dst
    if IPv6 in packet:
        return packet[IPv6].src, packet[IPv6].dst
    return None


def get_ports(packet):
    """Return the source and destination ports, or None if the packet has no ports."""
    if TCP in packet:
        return packet[TCP].sport, packet[TCP].dport
    if UDP in packet:
        return packet[UDP].sport, packet[UDP].dport
    return None


def describe(packet):
    """Return one line with the packet's time, source, destination, protocol, ports and size."""
    time = datetime.fromtimestamp(float(packet.time))
    source, destination = get_addresses(packet) or ("-", "-")
    ports = get_ports(packet)
    port_text = f"{ports[0]} -> {ports[1]}" if ports else "-"

    return f"{time} {source} -> {destination} {protocol(packet)} {port_text} {len(packet)} bytes"


def print_top(title, counter, unit, limit=5):
    """Print the largest totals in a counter, biggest first."""
    print(f"\n{title}")
    if not counter:
        print("  none")
    for name, total in counter.most_common(limit):
        print(f"  {name}: {total} {unit}")


def summarise(packets):
    """Print totals for protocols, senders and ports."""
    protocols = Counter()
    bytes_sent = Counter()
    service_ports = Counter()

    for packet in packets:
        protocols[protocol(packet)] += 1

        addresses = get_addresses(packet)
        if addresses:
            source, _ = addresses
            bytes_sent[source] += len(packet)

        ports = get_ports(packet)
        if ports:
            # The lower port is usually the service; the higher one is temporary.
            service_ports[min(ports)] += 1

    print(f"Packets: {sum(protocols.values())}")
    print_top("Protocols", protocols, "packets", limit=None)
    print_top("Top senders", bytes_sent, "bytes")
    print_top("Top ports", service_ports, "packets")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", help="path to a .pcap or .pcapng file")
    parser.add_argument(
        "--summary", action="store_true", help="show totals instead of every packet"
    )
    args = parser.parse_args()

    try:
        with PcapReader(args.capture) as packets:
            if args.summary:
                summarise(packets)
            else:
                for number, packet in enumerate(packets, start=1):
                    print(number, describe(packet))
    except OSError as error:
        sys.exit(f"Could not read {args.capture}: {error}")


if __name__ == "__main__":
    main()
