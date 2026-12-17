"""
sniffer.py — Packet capture + dissection engine for the Basic Network Sniffer.

Two capture modes:
  * "simulation" (default) — builds *real* scapy packets (Ether/IP/TCP/DNS/…)
    from a scripted story of a laptop browsing the web, then dissects them
    exactly like a live capture. Works everywhere, no root needed — perfect
    for a classroom / presentation demo.
  * "live" — uses scapy.sniff() on a real interface. Needs root / CAP_NET_RAW
    on Linux. Falls back to simulation with a warning if it can't start.

Every packet is dissected into layers (Ethernet → IP → TCP/UDP → App) with
field-by-field explanations, so the UI can teach what each byte means.
"""

from __future__ import annotations

import base64
import random
import threading
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone

try:
    from scapy.all import (
        ARP, DNS, DNSQR, Ether, ICMP, IP, IPv6, Raw, TCP, UDP, wrpcap, sniff, get_if_list,
    )
    from scapy.config import conf as scapy_conf
    from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse  # noqa: F401
    SCAPY_AVAILABLE = True
except Exception:  # pragma: no cover
    SCAPY_AVAILABLE = False

# ---------------------------------------------------------------------------
# Protocol colours (shared with the UI via /api/stats)
# ---------------------------------------------------------------------------
PROTOCOL_COLORS = {
    "TCP": "#38bdf8",
    "UDP": "#a78bfa",
    "DNS": "#34d399",
    "HTTP": "#fb923c",
    "TLS": "#f472b6",
    "ICMP": "#f87171",
    "ARP": "#94a3b8",
    "IPv6": "#22d3ee",
    "Other": "#64748b",
}

# Human explanations for the fields we surface in the inspector.
FIELD_EXPLAIN = {
    "dst_mac": "Destination MAC — the hardware address of the device that should receive this frame on the local network.",
    "src_mac": "Source MAC — the hardware address of the device that sent this frame.",
    "type": "EtherType — says which protocol is inside (0x0800 = IPv4, 0x0806 = ARP).",
    "src_ip": "Source IP — the logical address of the sender. Like a postal return address.",
    "dst_ip": "Destination IP — the logical address of the receiver. Routers use this to forward the packet.",
    "ttl": "TTL (Time To Live) — hop counter. Each router decrements it; at 0 the packet is dropped. Stops packets looping forever.",
    "proto": "Protocol number — says what's inside the IP payload (6 = TCP, 17 = UDP, 1 = ICMP).",
    "id": "Identification — a number to reassemble fragments of the same packet.",
    "flags": "TCP flags — the control bits (SYN, ACK, FIN, RST…). They drive the connection handshake and teardown.",
    "seq": "Sequence number — the byte position in the stream. Lets the receiver reorder packets and detect loss.",
    "ack": "Acknowledgement number — 'I have received everything up to here'.",
    "sport": "Source port — identifies the sending application (e.g. 54321 = your browser tab).",
    "dport": "Destination port — identifies the receiving application (80 = HTTP, 443 = HTTPS, 53 = DNS).",
    "window": "Window size — how many bytes the sender is willing to receive. Flow control.",
    "type_icmp": "ICMP type — 8 = Echo Request (ping), 0 = Echo Reply.",
    "qname": "Query name — the domain being looked up (e.g. example.com).",
    "qr": "QR flag — 0 = query (asking), 1 = response (answering).",
    "rcode": "Response code — 0 = success (NOERROR).",
    "method": "HTTP method — GET means 'send me this page'.",
    "path": "HTTP path — which resource on the server to fetch.",
    "status": "HTTP status — 200 = OK, the server found it.",
    "length": "Packet length in bytes (on the wire).",
    "payload_preview": "Application payload — the actual data being carried (text, image bytes, encrypted TLS…).",
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _hexdump(data: bytes, width: int = 16) -> str:
    """Classic hex dump: offset | hex bytes | ASCII."""
    lines = []
    for i in range(0, len(data), width):
        chunk = data[i : i + width]
        hexpart = " ".join(f"{b:02x}" for b in chunk)
        asciipart = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{i:04x}  {hexpart:<{width*3}}  |{asciipart}|")
    return "\n".join(lines)


def _explain(field: str, value) -> str:
    return FIELD_EXPLAIN.get(field, "")


# ---------------------------------------------------------------------------
# Packet dissection — turn a scapy packet into a teachable dict
# ---------------------------------------------------------------------------
def dissect_packet(pkt, packet_id: int, captured_at: float) -> dict:
    """Dissect a scapy packet into layers + fields + a plain-English story."""
    raw = bytes(pkt)
    layers: list[dict] = []
    fields: list[dict] = []

    def add_field(name: str, value, explain_key: str | None = None):
        key = explain_key or name
        fields.append(
            {
                "name": name,
                "value": str(value),
                "explain": FIELD_EXPLAIN.get(key, ""),
            }
        )

    src_ip = dst_ip = src_mac = dst_mac = None
    sport = dport = None
    protocol = "Other"
    ttl = None
    flags = None
    payload_preview = ""
    narration = ""

    # --- Ethernet -------------------------------------------------------
    if pkt.haslayer(Ether):
        eth = pkt[Ether]
        src_mac, dst_mac = eth.src, eth.dst
        layers.append(
            {
                "name": "Ethernet",
                "summary": f"{eth.src} → {eth.dst}",
                "explain": "Link layer: delivers the frame to the next device on the local network using MAC addresses.",
            }
        )
        add_field("dst_mac", eth.dst)
        add_field("src_mac", eth.src)
        add_field("type", hex(eth.type))

    # --- ARP ------------------------------------------------------------
    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        protocol = "ARP"
        src_ip, dst_ip = arp.psrc, arp.pdst
        layers.append(
            {
                "name": "ARP",
                "summary": f"Who has {arp.pdst}? Tell {arp.psrc}",
                "explain": "ARP maps an IP address to a MAC address on the local network. 'Who has this IP?' → 'I do, here's my MAC.'",
            }
        )
        add_field("src_ip", arp.psrc)
        add_field("dst_ip", arp.pdst)
        add_field("type", "request" if arp.op == 1 else "reply")
        narration = (
            f"ARP: {arp.psrc} asks the whole local network 'Who has {arp.pdst}?' "
            f"so it can learn the MAC address before sending anything."
        )

    # --- IP / IPv6 ------------------------------------------------------
    if pkt.haslayer(IP):
        ip = pkt[IP]
        src_ip, dst_ip, ttl = ip.src, ip.dst, ip.ttl
        proto_name = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(ip.proto, f"IP/{ip.proto}")
        if protocol == "Other":
            protocol = proto_name
        layers.append(
            {
                "name": "IPv4",
                "summary": f"{ip.src} → {ip.dst} (TTL {ip.ttl})",
                "explain": "Network layer: routes the packet across networks using IP addresses. Routers read only this header to forward it.",
            }
        )
        add_field("src_ip", ip.src)
        add_field("dst_ip", ip.dst)
        add_field("ttl", ip.ttl)
        add_field("proto", f"{ip.proto} ({proto_name})")
        add_field("id", ip.id)
    elif pkt.haslayer(IPv6):
        ip6 = pkt[IPv6]
        src_ip, dst_ip = ip6.src, ip6.dst
        protocol = "IPv6"
        layers.append(
            {
                "name": "IPv6",
                "summary": f"{ip6.src[:18]}… → {ip6.dst[:18]}…",
                "explain": "IPv6: the modern successor to IPv4 with a vastly larger address space (128-bit addresses).",
            }
        )
        add_field("src_ip", ip6.src)
        add_field("dst_ip", ip6.dst)

    # --- ICMP -----------------------------------------------------------
    if pkt.haslayer(ICMP):
        icmp = pkt[ICMP]
        protocol = "ICMP"
        kind = "Echo Request (ping)" if icmp.type == 8 else "Echo Reply" if icmp.type == 0 else f"type {icmp.type}"
        layers.append(
            {
                "name": "ICMP",
                "summary": kind,
                "explain": "ICMP is used for diagnostics — ping checks if a host is alive and measures round-trip time.",
            }
        )
        add_field("type_icmp", f"{icmp.type} ({kind})")
        narration = (
            f"ICMP ping: {src_ip} asks {dst_ip} 'Are you there?' — "
            f"the reply (or lack of it) tells us about connectivity and latency."
        )

    # --- TCP ------------------------------------------------------------
    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        sport, dport, flags = tcp.sport, tcp.dport, str(tcp.flags)
        if protocol in ("Other", "TCP"):
            protocol = "TCP"
        flag_names = {
            "S": "SYN (synchronise — 'let's start')",
            "A": "ACK (acknowledge — 'got it')",
            "F": "FIN (finish — 'I'm done')",
            "R": "RST (reset — 'abort')",
            "P": "PSH (push — 'send now')",
        }
        flag_text = ", ".join(flag_names.get(f, f) for f in flags) or "no flags"
        layers.append(
            {
                "name": "TCP",
                "summary": f"{tcp.sport} → {tcp.dport} · {flags}",
                "explain": "TCP is reliable: it numbers every byte, acknowledges receipt, retransmits losses and controls flow. The flags drive the 3-way handshake.",
            }
        )
        add_field("sport", tcp.sport)
        add_field("dport", tcp.dport)
        add_field("flags", f"{flags} — {flag_text}")
        add_field("seq", tcp.seq)
        add_field("ack", tcp.ack)
        add_field("window", tcp.window)

    # --- UDP ------------------------------------------------------------
    if pkt.haslayer(UDP):
        udp = pkt[UDP]
        sport, dport = udp.sport, udp.dport
        if protocol in ("Other", "UDP"):
            protocol = "UDP"
        layers.append(
            {
                "name": "UDP",
                "summary": f"{udp.sport} → {udp.dport}",
                "explain": "UDP is fire-and-forget: no handshake, no retransmission, no ordering. Fast and lightweight — great for DNS and streaming.",
            }
        )
        add_field("sport", udp.sport)
        add_field("dport", udp.dport)
        add_field("length", udp.len)

    # --- DNS ------------------------------------------------------------
    if pkt.haslayer(DNS):
        dns = pkt[DNS]
        protocol = "DNS"
        qname = ""
        if dns.qd is not None:
            try:
                qname = dns.qd.qname.decode() if isinstance(dns.qd.qname, bytes) else str(dns.qd.qname)
            except Exception:
                qname = str(dns.qd.qname)
        is_response = dns.qr == 1
        layers.append(
            {
                "name": "DNS",
                "summary": (f"Response for {qname}" if is_response else f"Query: {qname}"),
                "explain": "DNS is the internet's phone book: it translates human names (example.com) into IP addresses. Usually over UDP port 53.",
            }
        )
        add_field("qname", qname or "—")
        add_field("qr", "1 (response)" if is_response else "0 (query)")
        add_field("rcode", dns.rcode)
        if is_response:
            answer = "—"
            if dns.an is not None:
                try:
                    answer = dns.an.rdata if hasattr(dns.an, "rdata") else str(dns.an)
                except Exception:
                    answer = str(dns.an)
            add_field("answer", answer)
            narration = (
                f"DNS response: the server answered '{qname}' → {answer}. "
                f"Now {src_ip} knows the IP address and can connect."
            )
        else:
            narration = (
                f"DNS query: {src_ip} asks the DNS server (port 53) "
                f"'What IP address is {qname}?' — every web visit starts here."
            )

    # --- HTTP -----------------------------------------------------------
    if pkt.haslayer(Raw) or (pkt.haslayer(TCP) and bytes(pkt[TCP].payload)):
        raw_load = bytes(pkt[TCP].payload) if pkt.haslayer(TCP) else bytes(pkt[Raw].load)
        try:
            text = raw_load.decode("utf-8", errors="replace")
        except Exception:
            text = ""
        payload_preview = text[:400]
        head = text.splitlines()[0] if text else ""
        if head.startswith(("GET ", "POST ", "PUT ", "DELETE ", "HEAD ")):
            protocol = "HTTP"
            parts = head.split()
            method = parts[0] if parts else ""
            path = parts[1] if len(parts) > 1 else "/"
            layers.append(
                {
                    "name": "HTTP",
                    "summary": f"{method} {path}",
                    "explain": "HTTP is the language of the web: a request/response protocol on top of TCP. GET asks for a page; the server replies with a status + content.",
                }
            )
            add_field("method", method)
            add_field("path", path)
            narration = (
                f"HTTP request: {src_ip} sends '{method} {path}' to {dst_ip}:{dport} — "
                f"this is the moment a web page actually gets requested."
            )
        elif head.startswith("HTTP/"):
            protocol = "HTTP"
            status = head
            layers.append(
                {
                    "name": "HTTP",
                    "summary": status,
                    "explain": "HTTP response: the server's answer. 200 OK means success; 404 means not found; 500 means server error.",
                }
            )
            add_field("status", status)
            narration = (
                f"HTTP response: {src_ip} replies '{status}' to {dst_ip} — "
                f"the web page content follows in the payload."
            )
        elif raw_load[:1] == b"\x16" and dport in (443, 8443) or (raw_load[:1] == b"\x16" and sport in (443, 8443)):
            protocol = "TLS"
            layers.append(
                {
                    "name": "TLS",
                    "summary": "ClientHello (encrypted handshake)",
                    "explain": "TLS encrypts traffic (HTTPS). The ClientHello starts the handshake: cipher suites, supported versions, SNI hostname. Everything after is encrypted — that's why you can't read HTTPS payloads in a sniffer.",
                }
            )
            add_field("payload_preview", f"TLS record, {len(raw_load)} bytes (encrypted)")
            narration = (
                f"TLS ClientHello: {src_ip} starts an encrypted session with {dst_ip}:443. "
                f"From here on, the content is encrypted — privacy by design."
            )
        else:
            # Generic payload
            if protocol == "Other":
                protocol = "Other"
            layers.append(
                {
                    "name": "Payload",
                    "summary": f"{len(raw_load)} bytes of data",
                    "explain": "The payload is the actual data being carried — text, image bytes, or encrypted content depending on the application.",
                }
            )
            add_field("payload_preview", text[:200] if text.strip() else f"{len(raw_load)} binary bytes")
            if not narration:
                narration = (
                    f"{protocol} packet: {src_ip} → {dst_ip} carrying {len(raw_load)} bytes of data."
                )

    # --- Fallback narration --------------------------------------------
    if not narration:
        if protocol == "TCP":
            narration = (
                f"TCP packet: {src_ip}:{sport} → {dst_ip}:{dport} with flags [{flags}]. "
                f"TCP guarantees ordered, reliable delivery of these bytes."
            )
        elif protocol == "UDP":
            narration = (
                f"UDP packet: {src_ip}:{sport} → {dst_ip}:{dport}. "
                f"UDP sends without guarantees — fast, but the app handles any loss."
            )
        else:
            narration = f"{protocol} packet: {src_ip} → {dst_ip} ({len(raw)} bytes on the wire)."

    return {
        "id": packet_id,
        "timestamp": captured_at,
        "time_str": datetime.fromtimestamp(captured_at, tz=timezone.utc).strftime("%H:%M:%S.%f")[:-3],
        "protocol": protocol,
        "src_ip": src_ip or "—",
        "dst_ip": dst_ip or "—",
        "src_mac": src_mac or "—",
        "dst_mac": dst_mac or "—",
        "src_port": sport,
        "dst_port": dport,
        "length": len(raw),
        "ttl": ttl,
        "flags": flags,
        "layers": layers,
        "fields": fields,
        "payload_preview": payload_preview,
        "hex": _hexdump(raw),
        "raw_hex": raw.hex(),
        "narration": narration,
    }


# ---------------------------------------------------------------------------
# Simulation — a scripted story of one laptop browsing the web
# ---------------------------------------------------------------------------
LOCAL_MAC = "aa:bb:cc:dd:ee:01"
ROUTER_MAC = "aa:bb:cc:dd:ee:ff"
SERVER_MAC = "00:11:22:33:44:55"
LAPTOP = "192.168.1.10"
ROUTER = "192.168.1.1"
DNS_SERVER = "8.8.8.8"
WEB_SERVER = "93.184.216.34"  # example.com
GOOGLE_IP = "142.250.80.46"


class _Story:
    """Cycles through a realistic browsing story with light randomisation."""

    def __init__(self):
        self.step = 0
        self.seq = random.randint(1000, 9000)
        self.dns_id = random.randint(1000, 60000)
        self.sport = random.randint(40000, 60000)

    def _eth(self, dst=SERVER_MAC, src=LOCAL_MAC):
        return Ether(dst=dst, src=src)

    def next_packet(self):
        s = self.step
        self.step += 1
        seq, sport = self.seq, self.sport
        self.seq += random.randint(100, 900)
        self.dns_id += 1

        if s % 14 == 0:  # ARP — who has the router?
            return self._eth(dst="ff:ff:ff:ff:ff:ff") / ARP(psrc=LAPTOP, pdst=ROUTER, op=1)
        if s % 14 == 1:  # ARP reply
            return self._eth(dst=LOCAL_MAC, src=ROUTER_MAC) / ARP(psrc=ROUTER, pdst=LAPTOP, op=2, hwsrc=ROUTER_MAC, hwdst=LOCAL_MAC)
        if s % 14 == 2:  # DNS query
            return self._eth(dst=ROUTER_MAC) / IP(src=LAPTOP, dst=DNS_SERVER, ttl=64) / UDP(sport=sport, dport=53) / DNS(id=self.dns_id, rd=1, qd=DNSQR(qname="example.com"))
        if s % 14 == 3:  # DNS response
            from scapy.layers.dns import DNSRR
            return (
                self._eth(dst=LOCAL_MAC, src=ROUTER_MAC)
                / IP(src=DNS_SERVER, dst=LAPTOP, ttl=117)
                / UDP(sport=53, dport=sport)
                / DNS(id=self.dns_id, qr=1, rd=1, ra=1, qd=DNSQR(qname="example.com"), an=DNSRR(rrname="example.com", rdata=WEB_SERVER, ttl=300))
            )
        if s % 14 == 4:  # TCP SYN
            return self._eth(dst=ROUTER_MAC) / IP(src=LAPTOP, dst=WEB_SERVER, ttl=64) / TCP(sport=sport, dport=80, flags="S", seq=seq, window=64240)
        if s % 14 == 5:  # TCP SYN-ACK
            return self._eth(dst=LOCAL_MAC, src=SERVER_MAC) / IP(src=WEB_SERVER, dst=LAPTOP, ttl=54) / TCP(sport=80, dport=sport, flags="SA", seq=seq + 1000, ack=seq + 1, window=65535)
        if s % 14 == 6:  # TCP ACK
            return self._eth(dst=ROUTER_MAC) / IP(src=LAPTOP, dst=WEB_SERVER, ttl=64) / TCP(sport=sport, dport=80, flags="A", seq=seq + 1, ack=seq + 1001, window=64240)
        if s % 14 == 7:  # HTTP GET
            return self._eth(dst=ROUTER_MAC) / IP(src=LAPTOP, dst=WEB_SERVER, ttl=64) / TCP(sport=sport, dport=80, flags="PA", seq=seq + 1, ack=seq + 1001) / Raw(load=b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: PacketLens/1.0\r\nAccept: text/html\r\n\r\n")
        if s % 14 == 8:  # HTTP 200
            body = b"<html><body><h1>Example Domain</h1><p>This domain is for use in examples.</p></body></html>"
            return self._eth(dst=LOCAL_MAC, src=SERVER_MAC) / IP(src=WEB_SERVER, dst=LAPTOP, ttl=54) / TCP(sport=80, dport=sport, flags="PA", seq=seq + 1001, ack=seq + 60) / Raw(load=b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
        if s % 14 == 9:  # TLS ClientHello (to Google)
            return self._eth(dst=ROUTER_MAC) / IP(src=LAPTOP, dst=GOOGLE_IP, ttl=64) / TCP(sport=sport + 1, dport=443, flags="PA", seq=seq + 2000, ack=seq + 3000) / Raw(load=b"\x16\x03\x01\x00\xc0\x01\x00\x00\xbc\x03\x03" + bytes(random.randint(0, 255) for _ in range(180)))
        if s % 14 == 10:  # ICMP ping request
            return self._eth(dst=ROUTER_MAC) / IP(src=LAPTOP, dst=ROUTER, ttl=64) / ICMP(type=8, code=0, id=1234, seq=1) / Raw(load=b"abcdefghijklmnopqrstuvwx")
        if s % 14 == 11:  # ICMP ping reply
            return self._eth(dst=LOCAL_MAC, src=ROUTER_MAC) / IP(src=ROUTER, dst=LAPTOP, ttl=255) / ICMP(type=0, code=0, id=1234, seq=1) / Raw(load=b"abcdefghijklmnopqrstuvwx")
        if s % 14 == 12:  # UDP streaming (e.g. video chunk)
            return self._eth(dst=ROUTER_MAC) / IP(src=LAPTOP, dst=GOOGLE_IP, ttl=64) / UDP(sport=sport + 2, dport=5004) / Raw(load=bytes(random.randint(0, 255) for _ in range(240)))
        # s % 14 == 13: TCP data / FIN
        return self._eth(dst=ROUTER_MAC) / IP(src=LAPTOP, dst=WEB_SERVER, ttl=64) / TCP(sport=sport, dport=80, flags="FA", seq=seq + 60, ack=seq + 1400)


# ---------------------------------------------------------------------------
# Engine — thread-safe packet store + capture threads
# ---------------------------------------------------------------------------
class SnifferEngine:
    MAX_PACKETS = 600

    def __init__(self):
        self._lock = threading.Lock()
        self._packets: list[dict] = []
        self._raw_packets: list = []  # scapy packets, for pcap export
        self._next_id = 1
        self.running = False
        self.mode = "simulation"  # "simulation" | "live"
        self.iface = None
        self.speed = 1.0  # simulation speed multiplier
        self.warning: str | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._story = _Story()
        self.started_at: float | None = None

    # -- lifecycle -------------------------------------------------------
    def start(self, mode: str = "simulation", iface: str | None = None, speed: float = 1.0):
        self.stop()
        self.mode = mode if mode in ("simulation", "live") else "simulation"
        self.iface = iface
        self.speed = max(0.2, min(4.0, float(speed or 1.0)))
        self.warning = None
        self._stop.clear()
        self.running = True
        self.started_at = time.time()
        if self.mode == "live":
            self._thread = threading.Thread(target=self._live_loop, daemon=True, name="live-sniff")
        else:
            self._thread = threading.Thread(target=self._sim_loop, daemon=True, name="sim-sniff")
        self._thread.start()
        return self.state()

    def stop(self):
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2)
        self._thread = None
        self.running = False

    def clear(self):
        with self._lock:
            self._packets.clear()
            self._raw_packets.clear()
            self._next_id = 1

    # -- loops -----------------------------------------------------------
    def _sim_loop(self):
        while not self._stop.is_set():
            pkt = self._story.next_packet()
            # Re-dissect from bytes to mimic a real capture off the wire.
            pkt = Ether(bytes(pkt))
            self._store(pkt)
            self._stop.wait(1.1 / self.speed)

    def _live_loop(self):
        if not SCAPY_AVAILABLE:
            self.warning = "scapy is not installed — live capture unavailable. Using simulation."
            self.mode = "simulation"
            self._sim_loop()
            return
        try:
            sniff(
                iface=self.iface or None,
                prn=self._store,
                store=False,
                timeout=1,
                stop_filter=lambda p: self._stop.is_set(),
            )
        except Exception as exc:  # permission denied etc.
            self.warning = (
                f"Live capture failed ({exc}). "
                "This usually means the app needs root / sudo. "
                "Falling back to simulation so the demo keeps working."
            )
            self.mode = "simulation"
            self._sim_loop()

    # -- store -----------------------------------------------------------
    def _store(self, pkt):
        try:
            with self._lock:
                pid = self._next_id
                self._next_id += 1
                info = dissect_packet(pkt, pid, time.time())
                self._packets.append(info)
                self._raw_packets.append(pkt)
                if len(self._packets) > self.MAX_PACKETS:
                    self._packets.pop(0)
                    self._raw_packets.pop(0)
        except Exception:
            pass  # never let a bad packet kill the capture thread

    # -- queries ---------------------------------------------------------
    def state(self) -> dict:
        with self._lock:
            count = len(self._packets)
            latest = self._packets[-1]["id"] if self._packets else 0
        return {
            "running": self.running,
            "mode": self.mode,
            "iface": self.iface,
            "speed": self.speed,
            "count": count,
            "latest_id": latest,
            "warning": self.warning,
            "started_at": self.started_at,
            "scapy_available": SCAPY_AVAILABLE,
        }

    def packets_since(self, since: int = 0, limit: int = 200) -> dict:
        with self._lock:
            new = [p for p in self._packets if p["id"] > since]
            total = len(self._packets)
            latest = self._packets[-1]["id"] if self._packets else 0
        # Strip heavy fields for the list view (full detail via /api/packet/<id>)
        slim = [
            {k: v for k, v in p.items() if k not in ("hex", "raw_hex", "layers", "fields")}
            for p in new[-limit:]
        ]
        return {"packets": slim, "total": total, "latest_id": latest}

    def get_packet(self, pid: int) -> dict | None:
        with self._lock:
            for p in self._packets:
                if p["id"] == pid:
                    return p
        return None

    def stats(self) -> dict:
        with self._lock:
            pkts = list(self._packets)
        by_proto = Counter(p["protocol"] for p in pkts)
        by_bytes = Counter()
        talkers = Counter()
        for p in pkts:
            by_bytes[p["protocol"]] += p["length"]
            talkers[p["src_ip"]] += 1
        # Timeline: packets per 5-second bucket (last ~60s)
        now = time.time()
        buckets = [0] * 12
        for p in pkts:
            age = now - p["timestamp"]
            idx = int(age // 5)
            if 0 <= idx < 12:
                buckets[11 - idx] += 1
        total_bytes = sum(p["length"] for p in pkts)
        return {
            "total_packets": len(pkts),
            "total_bytes": total_bytes,
            "by_protocol": dict(by_proto),
            "by_bytes": dict(by_bytes),
            "top_talkers": talkers.most_common(5),
            "timeline": buckets,
            "colors": PROTOCOL_COLORS,
        }

    def export_pcap(self) -> bytes | None:
        with self._lock:
            raw = list(self._raw_packets)
        if not raw or not SCAPY_AVAILABLE:
            return None
        import io
        buf = io.BytesIO()
        wrpcap(buf, raw)
        return buf.getvalue()

    def interfaces(self) -> list[str]:
        if not SCAPY_AVAILABLE:
            return []
        try:
            return [i for i in get_if_list() if not i.startswith("lo")]
        except Exception:
            return []
