# Network Traffic Analyser

A Python command-line tool for reading network traffic and showing what is happening in it. I'm building it to learn how network protocols and traffic monitoring work, as part of a home security lab.

**Status:** early development. It can list the packets in a saved capture file, label common protocols and ports, and summarise the traffic.

## Roadmap

- [x] Project setup
- [x] Read a saved capture file and list its packets
- [x] Identify protocols such as TCP, UDP and DNS
- [x] Summarise top talkers, ports and data volumes
- [ ] Capture live traffic
- [ ] Filter results and export to CSV or JSON
- [ ] Flag unusual patterns, such as one machine contacting many ports

## Setup

Developed for Ubuntu 24.04 with Python 3.

```bash
sudo apt install python3-venv
git clone https://github.com/neiljoshuacabral/network-traffic-analyser.git
cd network-traffic-analyser
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
python analyser.py path/to/capture.pcap
```

Each line shows the packet number, time, source, destination, protocol, ports and size. Ports appear as `-` for packets that are not TCP or UDP. Addresses appear as `-` for packets without an IP layer, such as ARP.

To see totals instead of every packet, add `--summary`:

```bash
python analyser.py path/to/capture.pcap --summary
```

This shows packets per protocol, the addresses that sent the most data and the busiest ports. For each packet it counts the lower of the two ports, which is usually the service.

## Responsible use

Only capture traffic on networks you own or have permission to monitor. Capture files can contain private data, so this repository ignores them.
