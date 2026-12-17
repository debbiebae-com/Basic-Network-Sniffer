"""
app.py — Basic Network Sniffer web app (Flask).

Run:  python app.py            (serves on http://0.0.0.0:5000)
      sudo python app.py       (enables real live capture on Linux)

The UI is a presentation prototype: every control explains itself, and a
built-in presenter script walks you through the demo step by step.
"""

from __future__ import annotations

import os

from flask import Flask, jsonify, render_template, request, send_file

from sniffer import SnifferEngine

app = Flask(__name__)
engine = SnifferEngine()

# Auto-start simulation so the demo is alive the moment the page opens.
engine.start(mode="simulation", speed=1.0)


@app.route("/")
def index():
    return render_template("index.html")


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------
@app.get("/api/state")
def api_state():
    return jsonify(engine.state())


@app.get("/api/packets")
def api_packets():
    since = int(request.args.get("since", 0) or 0)
    limit = int(request.args.get("limit", 200) or 200)
    return jsonify(engine.packets_since(since=since, limit=limit))


@app.get("/api/packet/<int:pid>")
def api_packet(pid: int):
    pkt = engine.get_packet(pid)
    if pkt is None:
        return jsonify({"error": "packet not found"}), 404
    return jsonify(pkt)


@app.get("/api/stats")
def api_stats():
    return jsonify(engine.stats())


@app.get("/api/interfaces")
def api_interfaces():
    return jsonify({"interfaces": engine.interfaces()})


@app.post("/api/start")
def api_start():
    body = request.get_json(silent=True) or {}
    state = engine.start(
        mode=body.get("mode", "simulation"),
        iface=body.get("iface") or None,
        speed=float(body.get("speed", 1.0) or 1.0),
    )
    return jsonify(state)


@app.post("/api/stop")
def api_stop():
    engine.stop()
    return jsonify(engine.state())


@app.post("/api/clear")
def api_clear():
    engine.clear()
    return jsonify(engine.state())


@app.get("/api/export/pcap")
def api_export():
    data = engine.export_pcap()
    if data is None:
        return jsonify({"error": "No packets captured yet."}), 400
    import io

    return send_file(
        io.BytesIO(data),
        mimetype="application/vnd.tcpdump.pcap",
        as_attachment=True,
        download_name="packets.pcap",
    )


@app.get("/api/health")
def api_health():
    return jsonify({"ok": True, "scapy": engine.state()["scapy_available"]})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    print(f"PacketLens running at http://0.0.0.0:{port}")
    print("Tip: run with sudo to enable real live capture; simulation works without it.")
    app.run(host="0.0.0.0", port=port, threaded=True)
