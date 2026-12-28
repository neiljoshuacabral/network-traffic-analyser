"""Read a packet capture file and list the packets in it."""

import argparse
import sys
from datetime import datetime

from scapy.all import IP, IPv6, PcapReader


def describe(packet):
    """Return one line with the packet's time, source, destination and size."""
    time = datetime.fromtimestamp(float(packet.time))
    size = len(packet)

    if IP in packet:
        source, destination = packet[IP].src, packet[IP].dst
    elif IPv6 in packet:
        source, destination = packet[IPv6].src, packet[IPv6].dst
    else:
        source, destination = "-", "-"

    return f"{time} {source} -> {destination} {size} bytes"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", help="path to a .pcap or .pcapng file")
    args = parser.parse_args()

    try:
        with PcapReader(args.capture) as packets:
            for number, packet in enumerate(packets, start=1):
                print(number, describe(packet))
    except OSError as error:
        sys.exit(f"Could not read {args.capture}: {error}")


if __name__ == "__main__":
    main()
