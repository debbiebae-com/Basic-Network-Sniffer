/* PacketLens — presentation-first UI logic.
   Every interaction updates the narration bar so you always know what to say. */

"use strict";

const $ = (id) => document.getElementById(id);
const els = {
  narrationText: $("narrationText"),
  btnStart: $("btnStart"),
  btnClear: $("btnClear"),
  btnExport: $("btnExport"),
  modeSelect: $("modeSelect"),
  ifaceSelect: $("ifaceSelect"),
  ifaceGroup: $("ifaceGroup"),
  speedSelect: $("speedSelect"),
  modeBadge: $("modeBadge"),
  statusPill: $("statusPill"),
  warningBar: $("warningBar"),
  packetBody: $("packetBody"),
  packetCount: $("packetCount"),
  protoChips: $("protoChips"),
  searchInput: $("searchInput"),
  filterPreview: $("filterPreview"),
  inspectorEmpty: $("inspectorEmpty"),
  inspectorBody: $("inspectorBody"),
  flowDiagram: $("flowDiagram"),
  layerStack: $("layerStack"),
  fieldBody: $("fieldBody"),
  payloadBox: $("payloadBox"),
  hexBox: $("hexBox"),
  statPackets: $("statPackets"),
  statBytes: $("statBytes"),
  donutCanvas: $("donutCanvas"),
  donutLegend: $("donutLegend"),
  timelineCanvas: $("timelineCanvas"),
  talkerList: $("talkerList"),
  learnCard: $("learnCard"),
  learnTitle: $("learnTitle"),
  learnBody: $("learnBody"),
  tourPanel: $("tourPanel"),
  tourStepLabel: $("tourStepLabel"),
  tourBarFill: $("tourBarFill"),
  tourTitle: $("tourTitle"),
  tourSay: $("tourSay"),
  tourWhy: $("tourWhy"),
  tourIntro: $("tourIntro"),
  tourAction: $("tourAction"),
  tourActionStatus: $("tourActionStatus"),
  tourPoints: $("tourPoints"),
  tourPrev: $("tourPrev"),
  tourNext: $("tourNext"),
  shortcutsOverlay: $("shortcutsOverlay"),
};

const state = {
  running: false,
  mode: "simulation",
  latestId: 0,
  packets: [],          // all known packets (slim)
  selectedId: null,
  selectedIndex: -1,
  activeProtos: new Set(), // empty = show all
  search: "",
  tourStep: 0,
  tourRunning: false,
  tourBusy: false,
  tourRunId: 0,
  tourHistory: [],
  colors: {},
};

/* ------------------------------------------------------------------ */
/* Narration — the "what to say" bar                                   */
/* ------------------------------------------------------------------ */
function narrate(html) {
  els.narrationText.innerHTML = html;
}

/* ------------------------------------------------------------------ */
/* Explanations (every ⓘ dot)                                          */
/* ------------------------------------------------------------------ */
const EXPLAIN = {
  mode: ["Capture mode", "Simulation builds real scapy packets from a scripted story (a laptop browsing the web) and dissects them — no admin rights needed, so it always works. Live capture sniffs your real network interface and needs root/sudo. Start in Simulation for the demo; switch to Live only if you want to show real traffic."],
  iface: ["Network interface", "The network card to listen on (e.g. eth0, wlan0). 'Auto' lets scapy pick the default. Live mode only — Simulation ignores this."],
  speed: ["Simulation speed", "How fast the demo story plays. Slow (0.5×) is best when you want the audience to follow each packet; fast is good for showing volume."],
  packets: ["Captured packets", "Each row is one packet — a single unit of data on the network, with headers (envelope) + payload (letter). Click any row to dissect it in the inspector. The newest packets appear at the bottom."],
  inspector: ["Packet inspector", "This panel answers four questions: Who sent it to whom? What layers does it have? What does each field mean? What are the raw bytes? If you can explain one packet here, you can explain the whole project."],
  stats: ["Traffic overview", "The big picture: how many packets, how many bytes, which protocols dominate, when traffic spikes, and who talks the most. In a real investigation these five numbers are your first clues."],
};

document.querySelectorAll(".info-dot[data-explain]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const [title, body] = EXPLAIN[btn.dataset.explain] || ["Info", ""];
    els.learnTitle.textContent = title;
    els.learnBody.textContent = body;
    els.learnCard.hidden = false;
    narrate(`<strong>${title}:</strong> ${body}`);
  });
});
$("learnClose").addEventListener("click", () => (els.learnCard.hidden = true));

/* ------------------------------------------------------------------ */
/* API helpers                                                         */
/* ------------------------------------------------------------------ */
async function api(path, opts = {}) {
  const res = await fetch(path, { headers: { "Content-Type": "application/json" }, ...opts });
  if (!res.ok) throw new Error(await res.text());
  return res.json();
}

/* ------------------------------------------------------------------ */
/* Capture controls                                                    */
/* ------------------------------------------------------------------ */
function renderState(s) {
  state.running = s.running;
  state.mode = s.mode;
  els.btnStart.textContent = s.running ? "⏸ Pause capture" : "▶ Start capture";
  els.modeBadge.textContent = s.mode === "live" ? "● LIVE CAPTURE" : "● SIMULATION";
  els.modeBadge.className = "badge " + (s.mode === "live" ? "badge-live" : "badge-sim");
  els.statusPill.textContent = s.running ? `Capturing… ${s.count} packets` : "Paused";
  els.statusPill.classList.toggle("on", s.running);
  if (s.warning) {
    els.warningBar.hidden = false;
    els.warningBar.textContent = "⚠️ " + s.warning;
  } else {
    els.warningBar.hidden = true;
  }
}

async function refreshState() {
  try {
    renderState(await api("/api/state"));
  } catch { /* backend warming up */ }
}

els.btnStart.addEventListener("click", async () => {
  if (state.running) {
    renderState(await api("/api/stop", { method: "POST" }));
    narrate("<strong>Paused.</strong> Capture is stopped. The packets you already have stay on screen — click one to dissect it while the audience catches up.");
  } else {
    const body = {
      mode: els.modeSelect.value,
      iface: els.ifaceSelect.value || null,
      speed: parseFloat(els.speedSelect.value),
    };
    renderState(await api("/api/start", { method: "POST", body: JSON.stringify(body) }));
    narrate(
      body.mode === "live"
        ? "<strong>Live capture started.</strong> We are now listening on the real network interface. Every packet you see is genuine traffic. (If permissions block it, the app falls back to simulation automatically.)"
        : "<strong>Capture started (simulation).</strong> Watch the list: ARP finds the router, DNS finds the website’s IP, TCP shakes hands, then HTTP fetches the page. Click any packet to explain it."
    );
  }
});

els.btnClear.addEventListener("click", async () => {
  await api("/api/clear", { method: "POST" });
  state.packets = [];
  state.latestId = 0;
  state.selectedId = null;
  state.selectedIndex = -1;
  els.inspectorBody.hidden = true;
  els.inspectorEmpty.hidden = false;
  renderTable();
  narrate("<strong>Cleared.</strong> The packet list is empty. Press Start to capture a fresh story from the beginning — ARP, DNS, TCP handshake, HTTP…");
});

els.btnExport.addEventListener("click", async () => {
  try {
    const res = await fetch("/api/export/pcap");
    if (!res.ok) throw new Error("empty");
    const blob = await res.blob();
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "packets.pcap";
    a.click();
    URL.revokeObjectURL(a.href);
    narrate("<strong>Exported.</strong> You downloaded packets.pcap — the industry-standard capture file. Open it in Wireshark to show the audience the same packets in a professional tool.");
  } catch {
    narrate("<strong>Nothing to export yet.</strong> Capture at least one packet first, then export.");
  }
});

els.modeSelect.addEventListener("change", () => {
  const live = els.modeSelect.value === "live";
  els.ifaceGroup.hidden = !live;
  narrate(
    live
      ? "<strong>Live mode selected.</strong> Pick a network interface, then press Start. Note: live capture needs root/sudo — if it fails, the app falls back to simulation so your demo never dies."
      : "<strong>Simulation mode selected.</strong> The app will play a scripted browsing story using real scapy packets. This is the safest choice for a presentation."
  );
});

els.speedSelect.addEventListener("change", () => {
  narrate(`<strong>Speed set to ${els.speedSelect.value}×.</strong> Slower is better for teaching — the audience can follow each packet. Faster shows how busy a real network is.`);
});

async function loadInterfaces() {
  try {
    const { interfaces } = await api("/api/interfaces");
    interfaces.forEach((name) => {
      const opt = document.createElement("option");
      opt.value = name;
      opt.textContent = name;
      els.ifaceSelect.appendChild(opt);
    });
  } catch { /* ignore */ }
}

/* ------------------------------------------------------------------ */
/* Packet list + filters                                               */
/* ------------------------------------------------------------------ */
function protoColor(proto) {
  return state.colors[proto] || "#64748b";
}

function renderChips() {
  const protos = [...new Set(state.packets.map((p) => p.protocol))].sort();
  els.protoChips.innerHTML = "";
  const all = document.createElement("button");
  all.className = "chip" + (state.activeProtos.size === 0 ? " active" : "");
  all.style.background = state.activeProtos.size === 0 ? "var(--accent)" : "";
  all.textContent = "All protocols";
  all.addEventListener("click", () => {
    state.activeProtos.clear();
    renderChips(); renderTable();
    recordInteraction("Cleared the protocol filter; all captured protocols are visible.");
    narrate("<strong>Filter cleared.</strong> Showing every protocol again — TCP, UDP, DNS, HTTP, ICMP, ARP…");
  });
  els.protoChips.appendChild(all);
  protos.forEach((proto) => {
    const chip = document.createElement("button");
    const active = state.activeProtos.has(proto);
    chip.className = "chip" + (active ? " active" : "");
    chip.style.background = active ? protoColor(proto) : "";
    chip.textContent = proto;
    chip.addEventListener("click", () => {
      active ? state.activeProtos.delete(proto) : state.activeProtos.add(proto);
      renderChips(); renderTable();
      recordInteraction(state.activeProtos.size ? `Applied protocol filter: ${[...state.activeProtos].join(", ")}.` : "Cleared the protocol filter; all protocols are visible.");
      narrate(
        state.activeProtos.size
          ? `<strong>Filtering to ${[...state.activeProtos].join(", ")}.</strong> This is how analysts hunt: ignore the noise, keep only the protocol you care about.`
          : "<strong>Filter cleared.</strong> Showing all protocols."
      );
    });
    els.protoChips.appendChild(chip);
  });
}

function visiblePackets() {
  const q = state.search.trim().toLowerCase();
  return state.packets.filter((p) => {
    if (state.activeProtos.size && !state.activeProtos.has(p.protocol)) return false;
    if (!q) return true;
    return (
      p.src_ip.includes(q) || p.dst_ip.includes(q) ||
      String(p.src_port || "").includes(q) || String(p.dst_port || "").includes(q) ||
      p.protocol.toLowerCase().includes(q) || (p.payload_preview || "").toLowerCase().includes(q)
    );
  });
}

function updateFilterPreview() {
  const n = visiblePackets().length;
  const parts = [];
  if (state.activeProtos.size) parts.push(`protocol in (${[...state.activeProtos].join(", ")})`);
  if (state.search.trim()) parts.push(`text contains "${state.search.trim()}"`);
  els.filterPreview.textContent = parts.length
    ? `In plain English: show packets where ${parts.join(" AND ")}. → ${n} match.`
    : `Showing all ${n} packets.`;
}

function renderTable(newIds = new Set()) {
  const rows = visiblePackets();
  els.packetCount.textContent = String(state.packets.length);
  if (!rows.length) {
    els.packetBody.innerHTML = `<tr class="empty-row"><td colspan="5">${state.packets.length ? "No packets match the current filter." : "No packets yet — press <strong>Start capture</strong>."}</td></tr>`;
  } else {
    els.packetBody.innerHTML = rows
      .map((p) => {
        const ports = p.src_port && p.dst_port ? `:${p.src_port} → :${p.dst_port}` : "";
        return `<tr data-id="${p.id}" class="${p.id === state.selectedId ? "selected" : ""} ${newIds.has(p.id) ? "new" : ""}">
          <td class="mono">${p.id}</td>
          <td class="mono">${p.time_str}</td>
          <td><span class="proto-badge" style="background:${protoColor(p.protocol)}">${p.protocol}</span></td>
          <td class="mono">${p.src_ip} → ${p.dst_ip}${ports ? `<br><span style="color:var(--muted)">${ports}</span>` : ""}</td>
          <td class="mono">${p.length} B</td>
        </tr>`;
      })
      .join("");
  }
  updateFilterPreview();
  els.packetBody.querySelectorAll("tr[data-id]").forEach((tr) => {
    tr.addEventListener("click", () => selectPacket(parseInt(tr.dataset.id, 10), true));
  });
}

els.searchInput.addEventListener("input", () => {
  state.search = els.searchInput.value;
  renderTable();
  recordInteraction(state.search.trim() ? `Applied packet search: ${state.search.trim()}.` : "Cleared the packet search.");
  if (state.search.trim()) {
    narrate(`<strong>Searching for “${state.search.trim()}”.</strong> The preview below the box translates your filter into plain English — that’s exactly what a BPF filter does on the command line.`);
  }
});

/* ------------------------------------------------------------------ */
/* Inspector                                                           */
/* ------------------------------------------------------------------ */
async function selectPacket(id, userInitiated = false) {
  state.selectedId = id;
  const idx = state.packets.findIndex((p) => p.id === id);
  state.selectedIndex = idx;
  renderTable();
  let full;
  try {
    full = await api(`/api/packet/${id}`);
  } catch {
    return;
  }
  els.inspectorEmpty.hidden = true;
  els.inspectorBody.hidden = false;

  // Flow diagram
  const color = protoColor(full.protocol);
  els.flowDiagram.innerHTML = `
    <div class="flow-node"><div class="ip">${full.src_ip}</div><div class="role">Source</div></div>
    <div class="flow-arrow"><span class="flow-dot">●</span><span class="flow-proto" style="color:${color}">${full.protocol} · ${full.length} B</span>➜</div>
    <div class="flow-node"><div class="ip">${full.dst_ip}</div><div class="role">Destination</div></div>`;

  // Layers
  els.layerStack.innerHTML = full.layers
    .map((l, i) => `<div class="layer" style="border-left-color:${color}">
        <div class="layer-name">Layer ${i + 1} · ${l.name}</div>
        <div class="layer-summary">${l.summary}</div>
        <p class="layer-explain">${l.explain}</p>
      </div>`)
    .join("");

  // Fields
  els.fieldBody.innerHTML = full.fields
    .map((f) => `<tr><td>${f.name}</td><td class="fval">${f.value}</td><td class="fexp">${f.explain || ""}</td></tr>`)
    .join("");

  els.payloadBox.textContent = full.payload_preview || "(no application payload — this packet is pure headers)";
  els.hexBox.textContent = full.hex;

  if (userInitiated) {
    updateContextForPacket(full);
    recordInteraction(`Selected packet #${full.id} (${full.protocol}) and opened its full dissection.`);
    narrate(`<strong>Packet #${full.id} — ${full.protocol}:</strong> ${full.narration} The layers below show how it’s wrapped: each layer adds its own header, like Russian dolls.`);
  }
}

/* ------------------------------------------------------------------ */
/* Polling + stats charts                                              */
/* ------------------------------------------------------------------ */
async function pollPackets() {
  try {
    const data = await api(`/api/packets?since=${state.latestId}&limit=200`);
    if (data.packets.length) {
      const newIds = new Set(data.packets.map((p) => p.id));
      state.packets.push(...data.packets);
      if (state.packets.length > 600) state.packets = state.packets.slice(-600);
      state.latestId = data.latest_id;
      renderChips();
      renderTable(newIds);
      // Auto-select the first packet so the inspector is never empty during a demo.
      if (state.selectedId === null && state.packets.length) {
        selectPacket(state.packets[0].id);
      }
    }
    els.packetCount.textContent = String(data.total);
  } catch { /* ignore */ }
}

function drawDonut(byProto, total) {
  const ctx = els.donutCanvas.getContext("2d");
  const W = els.donutCanvas.width, H = els.donutCanvas.height;
  ctx.clearRect(0, 0, W, H);
  const entries = Object.entries(byProto).sort((a, b) => b[1] - a[1]);
  let angle = -Math.PI / 2;
  const cx = W / 2, cy = H / 2, r = 58;
  entries.forEach(([proto, count]) => {
    const slice = (count / Math.max(total, 1)) * Math.PI * 2;
    ctx.beginPath();
    ctx.moveTo(cx, cy);
    ctx.arc(cx, cy, r, angle, angle + slice);
    ctx.closePath();
    ctx.fillStyle = protoColor(proto);
    ctx.fill();
    angle += slice;
  });
  ctx.beginPath();
  ctx.arc(cx, cy, r * 0.58, 0, Math.PI * 2);
  ctx.fillStyle = "#0f1a2e";
  ctx.fill();
  ctx.fillStyle = "#e8eefc";
  ctx.font = "800 20px monospace";
  ctx.textAlign = "center";
  ctx.fillText(String(total), cx, cy + 7);
  els.donutLegend.innerHTML = entries
    .map(([proto, count]) => `<li><span class="swatch" style="background:${protoColor(proto)}"></span>${proto} — ${count} (${Math.round((count / Math.max(total, 1)) * 100)}%)</li>`)
    .join("");
}

function drawTimeline(buckets) {
  const ctx = els.timelineCanvas.getContext("2d");
  const W = els.timelineCanvas.width, H = els.timelineCanvas.height;
  ctx.clearRect(0, 0, W, H);
  const max = Math.max(...buckets, 1);
  const bw = W / buckets.length;
  buckets.forEach((v, i) => {
    const h = (v / max) * (H - 14);
    ctx.fillStyle = "#38bdf8";
    ctx.fillRect(i * bw + 2, H - h, bw - 4, h);
  });
  ctx.fillStyle = "#9db2d4";
  ctx.font = "10px monospace";
  ctx.fillText("60s ago", 2, 10);
  ctx.fillText("now", W - 24, 10);
}

async function pollStats() {
  try {
    const s = await api("/api/stats");
    state.colors = s.colors || {};
    els.statPackets.textContent = String(s.total_packets);
    els.statBytes.textContent = s.total_bytes.toLocaleString();
    drawDonut(s.by_protocol, s.total_packets);
    drawTimeline(s.timeline);
    els.talkerList.innerHTML = s.top_talkers.length
      ? s.top_talkers.map(([ip, n]) => `<li><span class="swatch" style="background:var(--accent)"></span><span class="mono">${ip}</span> — ${n} packets</li>`).join("")
      : `<li style="color:var(--muted)">No traffic yet.</li>`;
  } catch { /* ignore */ }
}

/* ------------------------------------------------------------------ */
/* Automated presenter walkthrough                                     */
/* ------------------------------------------------------------------ */
const TOUR = [
  { id:"capture", target:"#packetPanel", title:"1 · Start the packet story",
    intro:"Begin with a clean, repeatable demonstration capture.",
    say:"PacketLens is now generating a controlled browsing story. The simulation creates Scapy packet objects and sends them through the same dissection pipeline used for captured traffic. This keeps the demonstration reproducible without requiring privileged network access.",
    points:["A packet is a framed unit of network communication.","The sample traffic is generated locally and labelled as simulation.","The capture list updates from the live application API."],
    why:"This establishes the data source and makes the rest of the walkthrough traceable to one simulated browsing session.",
    viewing:"The captured-packet table, populated by the active simulation.", does:"Collects and timestamps packet records for inspection.", how:"The Flask API exposes the engine's in-memory packet store; the browser polls for new records.", significance:"A visible packet stream is the evidence base for every later inspection." },
  { id:"dns", target:"#packetPanel", title:"2 · Resolve the destination",
    intro:"Follow the browsing story from a domain name to an address.",
    say:"Before a client can connect to a named website, it needs an IP address. This DNS exchange asks for example.com and shows the corresponding response. The selected row is a real record produced by PacketLens's simulation engine.",
    points:["DNS translates domain names into network addresses.","UDP port 53 is the familiar DNS transport in this sample.","The same simulated laptop remains the source of the browsing story."],
    why:"Name resolution is an early dependency in the connection workflow.",
    viewing:"The DNS query or response row and its protocol details.", does:"Filters the packet list to DNS and selects a matching record.", how:"The UI applies its existing protocol-chip state and calls the packet-detail endpoint.", significance:"It links a human-readable destination to the IP-level traffic that follows." },
  { id:"tcp", target:"#inspectorPanel", title:"3 · Establish reliable transport",
    intro:"Inspect the connection setup between the client and web server.",
    say:"With the destination resolved, the client establishes a TCP connection. The SYN, SYN-ACK and ACK flags form the familiar three-way handshake. Sequence numbers, acknowledgement numbers and window size help TCP provide ordered, reliable delivery.",
    points:["TCP uses flags to manage connection state.","Sequence and acknowledgement numbers track bytes in the stream.","The source and destination ports identify the communicating applications."],
    why:"The transport layer explains how application data can move reliably between endpoints.",
    viewing:"The selected TCP packet, its flow direction, protocol layers and header fields.", does:"Filters to TCP and opens a handshake packet in the inspector.", how:"The packet inspector fetches the full dissection and renders its layer and field explanations.", significance:"The handshake is the transition from name resolution to an established application connection." },
  { id:"http", target:"#inspectorPanel", title:"4 · Request and receive the page",
    intro:"Inspect the application-level exchange that completes the sample web request.",
    say:"The client now sends an HTTP GET request for the root page, and the server answers with HTTP 200 OK. PacketLens exposes the method, path, status line and readable payload preview, connecting the low-level headers to the action a person recognizes: loading a web page.",
    points:["GET identifies the requested resource.","HTTP 200 OK indicates a successful response in this sample.","The payload preview and hex dump expose different views of the packet data."],
    why:"This is the clearest end-to-end outcome in the simulated browsing workflow.",
    viewing:"The HTTP request or response selected in the packet inspector.", does:"Filters to HTTP and selects the request/response record.", how:"The existing dissector identifies HTTP start lines and attaches field-level explanations.", significance:"It shows how network packets carry an application transaction." },
  { id:"tls", target:"#inspectorPanel", title:"5 · See encrypted traffic",
    intro:"Compare readable HTTP with the beginning of an encrypted HTTPS session.",
    say:"The capture also contains a TLS ClientHello directed to port 443. The handshake metadata can be recognized, but the application content is encrypted. PacketLens deliberately does not present encrypted bytes as readable website content.",
    points:["TLS protects application data in transit.","A ClientHello begins negotiation for a secure session.","Encryption limits what a passive packet view can reveal."],
    why:"A useful sniffer must explain both what it can reveal and where encryption creates a boundary.",
    viewing:"The TLS packet and its transport and encryption-related layer explanation.", does:"Filters to TLS and selects the simulated ClientHello packet.", how:"The dissector recognizes the TLS record marker and labels the payload as encrypted.", significance:"It demonstrates realistic visibility limits rather than implying that HTTPS content is exposed." },
  { id:"overview", target:"#statsPanel", title:"6 · Read the traffic overview",
    intro:"Step back from an individual packet and assess the capture as a whole.",
    say:"The traffic overview aggregates the same captured records into packet and byte totals, protocol distribution, activity over time and top source addresses. These summaries help an analyst spot dominant protocols, bursts of activity and the systems contributing most traffic.",
    points:["Packet and byte totals quantify the capture.","The donut summarizes protocol mix; the timeline shows activity over time.","Top talkers rank source addresses by packet count."],
    why:"Analysis combines packet-level evidence with a broader view of traffic patterns.",
    viewing:"The statistics cards and charts computed from the current capture.", does:"Clears the protocol/search filters so the complete capture contributes to the overview.", how:"The browser requests /api/stats and renders counts, protocol buckets, timeline and source counters.", significance:"Aggregate context helps prioritize which individual packets deserve closer inspection." },
  { id:"export", target:"#btnExport", title:"7 · Preserve the evidence",
    intro:"Finish by exporting the captured packet set for deeper analysis.",
    say:"The demonstration ends with a PCAP export. This file preserves the captured packet bytes in a format that tools such as Wireshark can open for further protocol analysis. The export contains this application's current capture; in this walkthrough it is simulated demonstration traffic.",
    points:["PCAP is a portable packet-capture format.","The same records can be explored in a specialist analyzer.","Simulation output is demonstration data, not evidence from a production network."],
    why:"The workflow concludes with a reusable artifact and a clear boundary around the sample data.",
    viewing:"The export control and the completed capture summary.", does:"Requests the application's existing PCAP export endpoint and downloads the generated file.", how:"Flask serializes the engine's stored Scapy packets through the existing export route.", significance:"A capture becomes portable for deeper inspection, teaching and reproducible analysis." }
];

const CONTEXT = ["viewing","does","how","significance","note"];
function setContext(step, action) {
  $("contextTitle").textContent = step.title.replace(/^\d+ · /,"");
  $("contextScene").textContent = `SCENE ${state.tourStep+1} / ${TOUR.length}`;
  $("contextViewing").textContent = step.viewing;
  $("contextDoes").textContent = step.does;
  $("contextHow").textContent = step.how;
  $("contextWhy").textContent = step.significance;
  $("contextNote").textContent = step.say;
  $("latestInteraction").textContent = action || "Scene prepared; waiting for the next walkthrough action.";
}
function recordInteraction(message) {
  const latest=$("latestInteraction");
  if(latest) latest.textContent=message;
}
function updateContextForPacket(packet) {
  $("contextTitle").textContent=`Packet #${packet.id} · ${packet.protocol}`;
  $("contextViewing").textContent=`Packet #${packet.id} from ${packet.src_ip} to ${packet.dst_ip}, displayed in the packet inspector.`;
  $("contextDoes").textContent="The inspector exposes the packet flow, protocol layers, decoded fields, payload preview and raw bytes.";
  $("contextHow").textContent="The backend dissects the captured Scapy packet and returns structured layer and field explanations to the browser.";
  $("contextWhy").textContent=`This ${packet.protocol} record adds packet-level evidence to the wider traffic story.`;
  $("contextNote").textContent=packet.narration||`Packet #${packet.id} is classified as ${packet.protocol}.`;
  $("contextScene").textContent="PACKET SELECTED";
}
function setAction(status, message, done=false) {
  els.tourActionStatus.textContent = status;
  els.tourActionStatus.classList.toggle("complete", done);
  els.tourAction.textContent = message;
  $("latestInteraction").textContent = message;
}
function clearSpotlight() {
  document.querySelectorAll(".spotlight").forEach((el) => el.classList.remove("spotlight"));
}
function focusTarget(selector) {
  clearSpotlight();
  const target = document.querySelector(selector);
  if (!target) return;
  target.classList.add("spotlight");
  target.scrollIntoView({ behavior:"smooth", block:"center", inline:"nearest" });
}
function sleep(ms) { return new Promise(resolve => setTimeout(resolve, ms)); }
async function waitForProtocol(protocol, timeout=9000) {
  const until = Date.now()+timeout;
  while (Date.now()<until) {
    if (!state.tourRunning) throw new Error("Walkthrough exited.");
    const found = state.packets.find(p => p.protocol===protocol);
    if (found) return found;
    await sleep(250);
  }
  throw new Error(`No ${protocol} packet arrived before the demo timeout.`);
}
function applyDemoFilter(protocol) {
  state.activeProtos = new Set([protocol]);
  state.search = "";
  els.searchInput.value = "";
  renderChips(); renderTable();
}
async function runSceneAction(index) {
  const step = TOUR[index];
  els.tourActionStatus.classList.remove("complete");
  setAction("RUNNING", "Preparing the application state for this scene…");
  if (step.id==="capture") {
    if (state.mode!=="simulation" || !state.running) {
      await api("/api/stop",{method:"POST"});
    }
    await api("/api/clear",{method:"POST"});
    state.packets=[]; state.latestId=0; state.selectedId=null; state.selectedIndex=-1;
    state.activeProtos.clear(); state.search=""; els.searchInput.value="";
    els.inspectorBody.hidden=true; els.inspectorEmpty.hidden=false;
    renderChips(); renderTable();
    els.modeSelect.value="simulation"; els.ifaceGroup.hidden=true;
    renderState(await api("/api/start",{method:"POST",body:JSON.stringify({mode:"simulation",speed:4})}));
    const first = await waitForProtocol("ARP",7000);
    if (!state.tourRunning) return;
    await selectPacket(first.id);
    setAction("ACTION COMPLETED", "Cleared the previous capture, started the local simulation at 4× speed and selected its first ARP frame.", true);
  } else if (["dns","tcp","http","tls"].includes(step.id)) {
    const protocol = step.id.toUpperCase();
    const packet = await waitForProtocol(protocol);
    if (!state.tourRunning) return;
    applyDemoFilter(protocol);
    await selectPacket(packet.id);
    const row = document.querySelector(`tr[data-id="${packet.id}"]`);
    if (row) row.scrollIntoView({behavior:"smooth",block:"center"});
    setAction("RECORD SELECTED", `${protocol} filter applied and packet #${packet.id} opened in the real packet inspector.`, true);
  } else if (step.id==="overview") {
    state.activeProtos.clear(); state.search=""; els.searchInput.value="";
    renderChips(); renderTable();
    await pollStats();
    setAction("FILTERS CLEARED", "Removed protocol and text filters; refreshed the aggregate charts using the full capture.", true);
  } else if (step.id==="export") {
    if (!state.tourRunning) return;
    const res=await fetch("/api/export/pcap");
    if(!res.ok) throw new Error("The capture has no packets available to export.");
    const blob=await res.blob();
    if (!state.tourRunning) return;
    const url=URL.createObjectURL(blob);
    const a=document.createElement("a"); a.href=url; a.download="packets.pcap";
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(()=>URL.revokeObjectURL(url),1500);
    setAction("EXPORT COMPLETED", "The current simulated capture was downloaded as packets.pcap. It can now be opened in Wireshark.", true);
  }
  await refreshState();
  focusTarget(step.target);
  if(step.id==="tcp"||step.id==="http"||step.id==="tls") {
    $("inspectorPanel").scrollIntoView({behavior:"smooth",block:"start"});
    const inner=step.id==="tls" ? els.layerStack : els.flowDiagram;
    inner.scrollIntoView({behavior:"smooth",block:"center"});
    inner.classList.add("spotlight");
  }
}
async function showTourStep(i) {
  if(!state.tourRunning || state.tourBusy) return;
  const runId=state.tourRunId;
  const next=Math.max(0,Math.min(TOUR.length-1,i));
  state.tourBusy=true; state.tourStep=next;
  const step=TOUR[next];
  els.tourStepLabel.textContent=`Scene ${next+1} of ${TOUR.length}`;
  els.tourBarFill.style.width=`${((next+1)/TOUR.length)*100}%`;
  els.tourTitle.textContent=step.title;
  els.tourIntro.textContent=step.intro;
  els.tourSay.textContent=step.say;
  els.tourWhy.textContent=step.why;
  els.tourPoints.innerHTML=step.points.map(p=>`<li>${p}</li>`).join("");
  els.tourPrev.disabled=true;
  els.tourNext.disabled=true;
  els.tourNext.textContent=next===TOUR.length-1?"Finish walkthrough":"Continue →";
  setContext(step,"Scene is preparing its demonstration action.");
  try {
    await runSceneAction(next);
    if (!state.tourRunning || runId!==state.tourRunId) return;
    narrate(`<strong>${step.title}:</strong> ${step.say}`);
  } catch(error) {
    if (!state.tourRunning || runId!==state.tourRunId) return;
    setAction("ACTION NEEDS ATTENTION",error.message||"The scene action could not be completed.",false);
    narrate(`<strong>Walkthrough paused:</strong> ${error.message||"A scene action could not be completed."}`);
  } finally {
    state.tourBusy=false;
    if (state.tourRunning && runId===state.tourRunId) {
      els.tourPrev.disabled=state.tourStep===0;
      els.tourNext.disabled=false;
    }
  }
}
function startTour() {
  state.tourRunId+=1; state.tourRunning=true; state.tourStep=0; state.tourPanelOpen=true;
  els.tourPanel.hidden=false;
  showTourStep(0);
}
function exitTour() {
  state.tourRunning=false; state.tourRunId+=1; state.tourPanelOpen=false; els.tourPanel.hidden=true;
  clearSpotlight();
  narrate("<strong>Walkthrough exited.</strong> Packet capture and the normal PacketLens controls remain available.");
}
function finishTour() {
  state.tourRunning=false;
  clearSpotlight();
  els.tourTitle.textContent="Demonstration complete";
  els.tourIntro.textContent="The packet story has been captured, inspected, summarized and exported.";
  els.tourSay.textContent="PacketLens has demonstrated a complete simulated browsing workflow: discovery, transport, application data, encryption visibility, traffic analysis and portable capture export.";
  els.tourActionStatus.textContent="WALKTHROUGH COMPLETE";
  els.tourAction.textContent="The PCAP export has been initiated. The application remains available for further manual exploration.";
  els.tourNext.textContent="Run again ↺";
  els.tourPrev.disabled=false;
  $("contextScene").textContent="COMPLETE";
  $("contextNote").textContent=els.tourSay.textContent;
  $("latestInteraction").textContent=els.tourAction.textContent;
  narrate("<strong>Walkthrough complete.</strong> The simulated packet workflow has been inspected and exported. No production network was changed.");
}
$("btnTour").addEventListener("click",()=>{ if(state.tourRunning){els.tourPanel.hidden=!els.tourPanel.hidden; if(!els.tourPanel.hidden) focusTarget(TOUR[state.tourStep].target);} else startTour(); });
$("tourClose").addEventListener("click",exitTour);
els.tourPrev.addEventListener("click",()=>showTourStep(state.tourStep-1));
els.tourNext.addEventListener("click",()=>{ if(!state.tourRunning){startTour();return;} if(state.tourStep===TOUR.length-1){finishTour();return;} showTourStep(state.tourStep+1); });
$("copyExplanation").addEventListener("click",async()=>{
  const text=`${els.tourTitle.textContent}\n\n${els.tourSay.textContent}\n\n${els.tourAction.textContent}`;
  try { await navigator.clipboard.writeText(text); $("copyExplanation").textContent="Copied"; }
  catch { $("copyExplanation").textContent="Copy unavailable"; }
  setTimeout(()=>$("copyExplanation").textContent="Copy explanation",1600);
});

/* ------------------------------------------------------------------ */
/* Shortcuts overlay + keyboard                                        */
/* ------------------------------------------------------------------ */
$("btnShortcuts").addEventListener("click", () => (els.shortcutsOverlay.hidden = false));
$("shortcutsClose").addEventListener("click", () => (els.shortcutsOverlay.hidden = true));
els.shortcutsOverlay.addEventListener("click", (e) => {
  if (e.target === els.shortcutsOverlay) els.shortcutsOverlay.hidden = true;
});

document.addEventListener("keydown", (e) => {
  const typing = ["INPUT", "SELECT", "TEXTAREA"].includes(document.activeElement?.tagName);
  if (e.key === "Escape") {
    els.shortcutsOverlay.hidden = true;
    els.tourPanel.hidden = true;
    els.learnCard.hidden = true;
    if(state.tourRunning) exitTour();
    clearSpotlight();
    return;
  }
  if (typing) return;
  if (e.key === " ") { e.preventDefault(); els.btnStart.click(); }
  else if (e.key.toLowerCase() === "c") els.btnClear.click();
  else if (e.key === "?") els.shortcutsOverlay.hidden = !els.shortcutsOverlay.hidden;
  else if (e.key === "ArrowRight" && !els.tourPanel.hidden) els.tourNext.click();
  else if (e.key === "ArrowLeft" && !els.tourPanel.hidden) showTourStep(state.tourStep - 1);
  else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
    e.preventDefault();
    const rows = visiblePackets();
    if (!rows.length) return;
    state.selectedIndex = Math.max(0, Math.min(rows.length - 1, state.selectedIndex + (e.key === "ArrowDown" ? 1 : -1)));
    selectPacket(rows[state.selectedIndex].id);
    document.querySelector(`tr[data-id="${rows[state.selectedIndex].id}"]`)?.scrollIntoView({ block: "nearest" });
  }
  else if (e.key === "Enter" && state.selectedId) selectPacket(state.selectedId, true);
  else if (/^[1-7]$/.test(e.key)) {
    if (!state.tourRunning) startTour();
    else { els.tourPanel.hidden = false; showTourStep(parseInt(e.key, 10) - 1); }
  }
});

/* ------------------------------------------------------------------ */
/* Boot                                                                */
/* ------------------------------------------------------------------ */
loadInterfaces();
refreshState();
pollPackets();
pollStats();
setInterval(pollPackets, 900);
setInterval(pollStats, 2000);
setInterval(refreshState, 3000);
