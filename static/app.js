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
  learnHow: $("learnHow"),
  learnWhy: $("learnWhy"),
  learnScript: $("learnScript"),
  tourPanel: $("tourPanel"),
  tourStepLabel: $("tourStepLabel"),
  tourBarFill: $("tourBarFill"),
  tourTitle: $("tourTitle"),
  tourSay: $("tourSay"),
  tourWhy: $("tourWhy"),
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
    const key = ({ mode: "mode", iface: "interface", speed: "speed", packets: "packet", inspector: "packet", stats: "stats" })[btn.dataset.explain] || "packet";
    showExplanation(key);
    const [title, body] = EXPLAIN[btn.dataset.explain] || ["Info", ""];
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
  if (state.search.trim()) {
    narrate(`<strong>Searching for “${state.search.trim()}”.</strong> The preview below the box explains the conditions used by this app’s table filter. This is a simple application-level search, not a BPF capture filter.`);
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
    narrate(`<strong>Packet #${full.id} — ${full.protocol}:</strong> ${full.narration} The layers below show how it’s wrapped: each layer adds its own header, like Russian dolls.`);
    showExplanation("packet", {
      title: `Packet #${full.id} — ${full.protocol}`,
      what: full.narration || EXPLANATION_DETAILS.packet.what,
      how: `This packet travels from ${full.src_ip} to ${full.dst_ip}. PacketLens decodes its available protocol layers and fields, then presents the payload preview and raw hexadecimal bytes.`,
      why: "A packet contains the addressing and protocol information needed to move data through a network. Inspecting it helps us understand the communication taking place.",
      script: `This is packet number ${full.id}, using ${full.protocol}. Its source address is ${full.src_ip} and its destination address is ${full.dst_ip}. The inspector lets us examine its layers, individual fields, payload preview and raw bytes.`
    });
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
/* Presenter script (guided tour)                                      */
/* ------------------------------------------------------------------ */
const TOUR = [
  {
    target: "#packetPanel",
    title: "1 · What is a packet?",
    say: "“Every message on the internet is chopped into packets — small, numbered chunks with a header and a payload. This list is our packets, arriving live.”",
    why: "Goal: define 'packet' in one sentence. Point at the newest row appearing.",
  },
  {
    target: "#inspectorPanel",
    title: "2 · Anatomy of one packet",
    say: "“Click any packet and we dissect it. Look at the layers: Ethernet, then IP, then TCP or UDP, then the application. Each layer wraps the next — like Russian dolls.”",
    why: "Goal: introduce encapsulation. Click a TCP packet, then an HTTP packet.",
  },
  {
    target: "#flowDiagram",
    title: "3 · Who is talking to whom?",
    say: "“This flow shows the source and destination IPs. IPs are like postal addresses — routers read them to forward packets across the internet.”",
    why: "Goal: source/destination IPs. Ask: 'What happens if the destination IP is wrong?'",
  },
  {
    target: "#protoChips",
    title: "4 · Protocols do different jobs",
    say: "“Filter by protocol. DNS finds addresses, TCP guarantees delivery, UDP is fast and simple, ICMP diagnoses, ARP finds devices locally. Each has a job.”",
    why: "Goal: protocol roles. Click the DNS chip, then TCP.",
  },
  {
    target: "#statsPanel",
    title: "5 · The big picture",
    say: "“The overview answers: how many packets, how many bytes, which protocols dominate, when traffic spikes, and who talks the most. These are an analyst’s first clues.”",
    why: "Goal: statistics. Point at the donut and the timeline spike on HTTP.",
  },
  {
    target: "#searchInput",
    title: "6 · Filtering like an analyst",
    say: "“Type an IP or port. The preview translates your filter into plain English — this is an application-level search rather than a BPF capture filter. Analysts use filters to narrow large captures to relevant traffic.”",
    why: "Goal: filtering. Try searching 443 or 8.8.8.8.",
  },
  {
    target: "#btnExport",
    title: "7 · Take it further",
    say: "“Export the capture as a .pcap and open it in Wireshark — the professional tool. Same packets, deeper analysis. That’s the bridge from this prototype to real network forensics.”",
    why: "Goal: next steps. Mention: permissions, encryption (HTTPS hides payloads), and ethics — only capture networks you own or have permission to inspect.",
  },
];

function clearSpotlight() {
  document.querySelectorAll(".spotlight").forEach((el) => el.classList.remove("spotlight"));
}

function showTourStep(i) {
  state.tourStep = Math.max(0, Math.min(TOUR.length - 1, i));
  const step = TOUR[state.tourStep];
  els.tourStepLabel.textContent = `Step ${state.tourStep + 1} of ${TOUR.length}`;
  els.tourBarFill.style.width = `${((state.tourStep + 1) / TOUR.length) * 100}%`;
  els.tourTitle.textContent = step.title;
  els.tourSay.textContent = step.say;
  els.tourWhy.textContent = step.why;
  els.tourPrev.disabled = state.tourStep === 0;
  els.tourNext.textContent = state.tourStep === TOUR.length - 1 ? "Restart ↺" : "Next →";
  clearSpotlight();
  const target = document.querySelector(step.target);
  if (target) {
    target.classList.add("spotlight");
    target.scrollIntoView({ behavior: "smooth", block: "center" });
  }
  narrate(`<strong>Presenter step ${state.tourStep + 1}:</strong> ${step.say}`);
}

$("btnTour").addEventListener("click", () => {
  els.tourPanel.hidden = !els.tourPanel.hidden;
  if (!els.tourPanel.hidden) showTourStep(state.tourStep);
  else clearSpotlight();
});
$("tourClose").addEventListener("click", () => { els.tourPanel.hidden = true; clearSpotlight(); });
els.tourPrev.addEventListener("click", () => showTourStep(state.tourStep - 1));
els.tourNext.addEventListener("click", () => {
  if (state.tourStep === TOUR.length - 1) showTourStep(0);
  else showTourStep(state.tourStep + 1);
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
    clearSpotlight();
    return;
  }
  if (typing) return;
  if (e.key === " ") { e.preventDefault(); els.btnStart.click(); }
  else if (e.key.toLowerCase() === "c") els.btnClear.click();
  else if (e.key === "?") els.shortcutsOverlay.hidden = !els.shortcutsOverlay.hidden;
  else if (e.key === "ArrowRight" && !els.tourPanel.hidden) showTourStep(state.tourStep + 1);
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
    els.tourPanel.hidden = false;
    showTourStep(parseInt(e.key, 10) - 1);
  }
});


/* ------------------------------------------------------------------ */
/* Contextual written explanations for interactive presentation        */
/* ------------------------------------------------------------------ */
const EXPLANATION_DETAILS = {
  start: {
    title: "Starting packet capture",
    what: "PacketLens has started collecting packets. In Simulation mode, the app plays a controlled browsing scenario; in Live mode, it listens to a selected network interface.",
    how: "The Flask backend controls the SnifferEngine. Scapy is used to build and dissect packets in the demonstration, or to capture packets from an interface when live capture is enabled.",
    why: "Capturing packets gives us evidence of how devices communicate and lets us inspect addressing, protocols, packet sizes and data.",
    script: "I am starting the packet capture. PacketLens uses Python and Scapy to collect or generate network packets and then analyse their structure. As traffic appears, we can inspect each packet to understand how devices exchange information."
  },
  pause: {
    title: "Pausing packet capture",
    what: "Capture has stopped for now. Packets already collected remain available for inspection.",
    how: "The app sends a stop request to the Flask backend, which tells the capture engine to stop collecting new packets. The existing packet records are not deleted.",
    why: "Pausing lets us examine a specific packet without new traffic continually arriving.",
    script: "I am pausing the capture so we can focus on the packets already collected. This does not erase the data; it simply stops adding new packets while we inspect the results."
  },
  clear: {
    title: "Clearing the packet list",
    what: "The current packet collection has been removed from the display and the capture history has been reset.",
    how: "The interface sends a clear request to the backend. The engine clears its stored packets and the browser resets the selected packet and table.",
    why: "Starting with an empty capture makes a demonstration easier to follow and prevents old packets from being confused with new results.",
    script: "The Clear control removes the current capture so we can begin a fresh demonstration. This gives us a clean packet list and makes it easier to follow the next sequence of network activity."
  },
  export: {
    title: "Exporting a packet capture",
    what: "The export control downloads the captured packets as a PCAP file, provided packets have been collected.",
    how: "The Flask endpoint serialises the captured packets into the PCAP format. PCAP is a widely supported format that packet-analysis tools can open.",
    why: "Exporting lets us continue analysis in tools such as Wireshark and compare this application's results with a dedicated network analyser.",
    script: "I can export the captured traffic as a PCAP file. This format is supported by tools such as Wireshark, so the same packet capture can be examined in more detail outside PacketLens."
  },
  mode: {
    title: "Choosing a capture mode",
    what: "Simulation mode uses a controlled demonstration sequence. Live capture mode attempts to listen to traffic on a real network interface.",
    how: "Simulation is designed to work without elevated capture permissions. Live capture depends on operating-system permissions and the availability of a suitable network interface.",
    why: "Simulation makes the demonstration repeatable. Live capture shows real traffic, but should only be used on networks you own or are authorised to monitor.",
    script: "PacketLens provides two modes. Simulation gives us predictable example traffic for learning, while Live Capture listens to a real network interface. I will use simulation for a repeatable demonstration, and live capture only where I have permission."
  },
  interface: {
    title: "Selecting a network interface",
    what: "A network interface is the connection through which a computer sends and receives traffic, such as Wi-Fi or Ethernet.",
    how: "In Live mode, Scapy uses the selected interface as the source for packet capture. Auto allows the capture engine to choose the default interface.",
    why: "Choosing the correct interface matters because traffic visible on one interface may not be visible on another.",
    script: "This setting selects which network interface PacketLens listens to. A computer may have Wi-Fi, Ethernet, or virtual interfaces, and selecting the correct one determines which traffic can be observed."
  },
  speed: {
    title: "Adjusting simulation speed",
    what: "This setting changes how quickly the scripted simulation presents packets.",
    how: "The selected multiplier is sent to the backend when capture starts and controls the timing of the simulation sequence. It does not make a real network faster.",
    why: "A slower speed gives viewers more time to read each packet, while a faster speed demonstrates a busier flow of traffic.",
    script: "The speed control changes the playback rate of the simulation only. I can slow it down to make individual packets easier to understand or speed it up to show a larger amount of traffic."
  },
  packet: {
    title: "Inspecting a captured packet",
    what: "The selected row represents one packet. Its source, destination, protocol and size are summarised in the table.",
    how: "PacketLens requests the full packet record from the backend and displays its flow, protocol layers, decoded fields, payload preview and hexadecimal bytes.",
    why: "Examining an individual packet connects the summary in the table to the underlying structure of network communication.",
    script: "I have selected a packet to inspect its contents. We can see where it came from, where it is going, which protocol it uses, and how the packet is structured into layers and fields."
  },
  filter: {
    title: "Filtering by protocol",
    what: "The protocol chips limit the visible packet rows to selected protocols. Choosing All protocols removes that restriction.",
    how: "The browser filters the packet records already loaded into the interface by their protocol label. This changes the displayed list, not the packets being captured.",
    why: "Protocol filtering helps isolate one kind of network activity so it is easier to study without unrelated packets in the way.",
    script: "I can use these protocol filters to focus on a particular type of traffic, such as TCP, UDP, DNS or ICMP. The filter changes which rows are displayed, making the capture easier to analyse."
  },
  search: {
    title: "Searching captured traffic",
    what: "The search box looks for matching IP addresses, port numbers, protocol names or payload preview text in the packets currently loaded.",
    how: "The browser applies a text match to the packet records and updates the visible table and match count. This is an interface search, not a kernel-level BPF capture filter.",
    why: "Searching helps locate a particular host, service or piece of visible payload text in a larger packet list.",
    script: "The search field helps narrow the displayed packets using an IP address, port, protocol or text preview. This is useful when investigating a particular host or service. It filters the results shown in the interface rather than changing what the capture engine collects."
  },
  stats: {
    title: "Understanding the traffic overview",
    what: "The overview summarises packet count, total bytes, protocol distribution, traffic over time and the busiest source addresses.",
    how: "The backend calculates these values from the captured packet records. The browser renders the protocol distribution and timeline as charts.",
    why: "Statistics reveal patterns that are difficult to notice by looking at individual packets, such as traffic bursts or unusually active hosts.",
    script: "This overview summarises the captured traffic. Packet and byte totals show the volume, the protocol chart shows the types of traffic, the timeline shows when packets arrived, and the top talkers list identifies the busiest source addresses."
  },
  payload: {
    title: "Reading the packet payload",
    what: "The payload is the data carried by a packet beyond its protocol headers. Some packets contain no application payload.",
    how: "PacketLens displays a readable preview of available payload bytes. The content may be text, binary data, encrypted data, or absent.",
    why: "The payload can help explain what an application is communicating, but encrypted protocols such as HTTPS generally prevent the application content from being read directly.",
    script: "The payload is the data carried inside the packet, while headers contain delivery and protocol information. Depending on the protocol, this preview may show readable text, binary content, or no application data. Encrypted traffic cannot normally be interpreted as plain text here."
  },
  hex: {
    title: "Viewing raw packet bytes",
    what: "The hexadecimal view shows the packet as raw bytes rather than as decoded protocol fields.",
    how: "Each byte is represented using a two-digit hexadecimal value. The decoded inspector translates selected byte ranges into protocol fields.",
    why: "Raw bytes provide the underlying evidence and help explain how protocol analysers interpret packet data.",
    script: "This hexadecimal dump shows the packet in its raw byte form. The inspector above translates parts of these bytes into meaningful protocol fields, while this view lets us see the original data representation."
  },
  tour: {
    title: "Guided presentation",
    what: "The presenter guide is a sequence of steps covering the main parts of the network sniffer.",
    how: "Each step highlights a relevant part of the interface and displays written presentation text alongside the demonstration.",
    why: "A consistent walkthrough helps the audience follow the task from packet capture through analysis and export.",
    script: "The guided presentation organises the demonstration into a clear sequence, from capturing packets to examining their structure, understanding protocols and exporting the results."
  }
};

function showExplanation(key, overrides = {}) {
  const item = { ...(EXPLANATION_DETAILS[key] || EXPLANATION_DETAILS.packet), ...overrides };
  els.learnTitle.textContent = item.title;
  els.learnBody.textContent = item.what;
  els.learnHow.textContent = item.how;
  els.learnWhy.textContent = item.why;
  els.learnScript.textContent = item.script;
  els.learnCard.hidden = false;
}

function explainInteraction(event) {
  const target = event.target;
  if (!(target instanceof Element)) return;
  if (target.closest("#learnCard, #tourPanel, #shortcutsOverlay")) return;
  const control = target.closest("button, select, input, tr[data-id], .stat-card, canvas, .layer, .flow-node");
  if (!control) return;

  const id = control.id;
  if (id === "btnStart") showExplanation(state.running ? "pause" : "start");
  else if (id === "btnClear") showExplanation("clear");
  else if (id === "btnExport") showExplanation("export");
  else if (id === "modeSelect") showExplanation("mode");
  else if (id === "ifaceSelect") showExplanation("interface");
  else if (id === "speedSelect") showExplanation("speed");
  else if (id === "btnTour") showExplanation("tour");
  else if (id === "searchInput") showExplanation("search");
  else if (control.matches("tr[data-id]")) showExplanation("packet");
  else if (control.matches("#protoChips button")) showExplanation("filter");
  else if (control.closest("#statsPanel") || control.id === "donutCanvas" || control.id === "timelineCanvas") showExplanation("stats");
  else if (control.closest("#inspectorPanel")) {
    if (control.closest(".layer")) {
      const layerName = control.querySelector(".layer-name")?.textContent || "Protocol layer";
      showExplanation("packet", {
        title: layerName,
        what: control.querySelector(".layer-summary")?.textContent || "This is one layer in the selected packet.",
        how: control.querySelector(".layer-explain")?.textContent || EXPLANATION_DETAILS.packet.how,
        why: "Network communication is layered. Each protocol layer provides a particular service to the layer above it.",
        script: "This section shows one layer of the packet. The layers work together to provide local delivery, network addressing, transport and application communication."
      });
    } else if (control.id === "payloadBox") showExplanation("payload");
    else if (control.id === "hexBox") showExplanation("hex");
    else showExplanation("packet");
  }
}

document.addEventListener("click", explainInteraction, true);
document.addEventListener("change", (event) => {
  if (event.target.id === "modeSelect") showExplanation("mode");
  else if (event.target.id === "ifaceSelect") showExplanation("interface");
  else if (event.target.id === "speedSelect") showExplanation("speed");
}, true);
document.addEventListener("input", (event) => {
  if (event.target.id === "searchInput") showExplanation("search");
}, true);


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
