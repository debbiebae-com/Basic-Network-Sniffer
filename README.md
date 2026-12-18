# PacketLens — Basic Network Sniffer

A presentation-oriented Python packet sniffer and protocol explainer. It pairs a Scapy capture/dissection engine with a guided, high-contrast web UI: packet list, layer-by-layer inspector, plain-English field explanations, traffic charts, searchable filters, PCAP export, and an automated presenter walkthrough. The walkthrough executes a connected simulated packet story, updates contextual explanations, selects real packet records, opens the inspector, refreshes traffic statistics, and exports a PCAP.

## Quick start

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python app.py
```

Open <http://localhost:5000>. Simulation starts automatically. It generates actual Scapy packets for an example browsing story (ARP → DNS → TCP handshake → HTTP, plus TLS, ICMP and UDP), and runs them through the same dissector as captured traffic. This mode needs no elevated permissions and is reliable for a demo.

## Live capture (optional)

On Linux, packet capture generally requires root or `CAP_NET_RAW`:

```bash
sudo .venv/bin/python app.py
```

Select **Live capture** and an interface (or Auto), then Start. If privileges or the interface prevent capture, the app reports the issue and switches to simulation so the presentation can continue. Only capture networks you own or have permission to inspect. HTTPS/TLS application data is encrypted and cannot be read as plaintext by this sniffer.

## Explain it in 60 seconds

1. **Packets** are the small units of data shown in the live list.
2. Select one and follow the **flow** from source to destination.
3. Walk down the layers: **Ethernet** (local hardware delivery), **IP** (routing), **TCP/UDP** (transport), then the application protocol.
4. The **fields** show what each header value means; the hex dump shows bytes on the wire.
5. Explain the story: ARP finds a local MAC address, DNS resolves a name, TCP establishes a reliable connection, HTTP requests a page. TLS encrypts modern HTTPS content.
6. Start **Presenter Notes** for a seven-scene automated demonstration. It resets the capture, starts the simulation, filters and selects DNS/TCP/HTTP/TLS records, reveals the traffic overview, and downloads a PCAP. The docked guide provides direct written narration, action status, key points, and a copy action.

## Features

- Simulation and optional live Scapy capture; bounded in-memory packet history.
- Per-packet Ethernet/IP/IPv6, TCP/UDP, DNS, HTTP, TLS, ICMP, and ARP analysis.
- Plain-English layer and field explanations, payload preview, raw hex dump.
- Protocol chips, text/IP/port search, protocol donut, activity timeline, top talkers.
- Download a `.pcap` file for Wireshark and keyboard shortcuts (`?` for help).
- Responsive dark UI with a docked Presenter Notes guide and contextual field guide.\n- Automated walkthrough actions use the existing capture, filter, packet-inspection, stats, and PCAP-export APIs.

## Project structure

- `app.py` — Flask routes and capture API.
- `sniffer.py` — Scapy packet construction, live capture, dissection, stats, PCAP export.
- `templates/index.html` — interface structure.
- `static/style.css`, `static/app.js` — presentation UI and interactions.

## Notes

Python 3.10+ is recommended. Dependencies are listed in `requirements.txt`. Live packet capture depends on OS permissions and interface availability; simulation is the default and remains fully functional without them.
