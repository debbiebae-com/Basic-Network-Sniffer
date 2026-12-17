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
    say: "“Type an IP or port. The preview translates your filter into plain English — that’s what BPF filters do on the command line, and it’s how we hunt for attacks.”",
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
/* Boot                                                                */
/* ------------------------------------------------------------------ */
loadInterfaces();
refreshState();
pollPackets();
pollStats();
setInterval(pollPackets, 900);
setInterval(pollStats, 2000);
setInterval(refreshState, 3000);
