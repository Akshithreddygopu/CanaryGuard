"use strict";

const $ = (id) => document.getElementById(id);
const state = {
  status: null,
  snapshots: [],
  audit: null,
  refreshing: false,
};

const escapeHtml = (value) =>
  String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");

const fmtTime = (timestamp) => {
  if (!timestamp) return "—";
  return new Date(timestamp * 1000).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
};

const fmtBytes = (bytes) => {
  if (!bytes) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  let value = bytes;
  let index = 0;
  while (value >= 1024 && index < units.length - 1) {
    value /= 1024;
    index += 1;
  }
  return `${value.toFixed(index === 0 ? 0 : 1)} ${units[index]}`;
};

const timeAgo = (timestamp) => {
  if (!timestamp) return "—";
  const seconds = Math.max(0, Math.floor(Date.now() / 1000 - timestamp));
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  return `${Math.floor(seconds / 3600)}h ago`;
};

async function api(path, options = {}) {
  const response = await fetch(path, options);
  let data = null;
  try {
    data = await response.json();
  } catch {
    data = { message: `HTTP ${response.status}` };
  }
  if (response.status === 401) {
    const next = encodeURIComponent(location.pathname + location.search);
    location.replace(`/login?next=${next}`);
    throw new Error("Authentication required");
  }
  if (!response.ok) {
    const detail = data?.detail || data?.message || `HTTP ${response.status}`;
    const error = new Error(detail);
    error.payload = data;
    throw error;
  }
  return data;
}

function toast(message, kind = "") {
  const node = document.createElement("div");
  node.className = `toast ${kind}`.trim();
  node.textContent = message;
  $("toasts").appendChild(node);
  setTimeout(() => node.remove(), 4200);
}

async function refresh() {
  if (state.refreshing) return;
  state.refreshing = true;
  try {
    const [status, snapshots, audit] = await Promise.all([
      api("/api/status"),
      api("/api/snapshots"),
      api("/api/audit?limit=40"),
    ]);
    state.status = status;
    state.snapshots = snapshots.snapshots || [];
    state.audit = audit;
    render();
  } catch (error) {
    $("ws-label").textContent = "api offline";
  } finally {
    state.refreshing = false;
  }
}

function render() {
  if (!state.status) return;
  renderRisk(state.status);
  renderCanaries(state.status);
  renderIncidents(state.status);
  renderUploads(state.status);
  renderSnapshots();
  renderAudit();
  renderLayers(state.status);
  renderSecurity(state.status);

  $("monitored-dir").textContent = state.status.protected_dir || "—";
  $("model-label").textContent = `model: ${state.status.model || "heuristic"}`;
  $("alert-threshold").textContent = Math.round(state.status.thresholds?.alert ?? 60);
  $("contain-threshold").textContent = Math.round(state.status.thresholds?.containment ?? 80);

  const lastEvent = state.status.events?.[0];
  $("last-event").textContent = lastEvent
    ? `${lastEvent.kind} · ${lastEvent.path.split(/[\\/]/).pop()} · ${timeAgo(lastEvent.timestamp)}`
    : "No events yet";
}

function renderRisk(status) {
  const score = Math.round(status.risk_score || 0);
  const level = status.risk_level || "NORMAL";
  const color = score >= 80 ? "#ff5c68" : score >= 60 ? "#ffb547" : score >= 30 ? "#51c8ff" : "#38d996";

  $("risk-score").textContent = String(score);
  $("risk-gauge").style.setProperty("--score", `${score}%`);
  $("risk-gauge").style.setProperty("--gauge-color", color);
  $("risk-level").textContent = level;
  $("risk-level").className = `level level-${level.toLowerCase()}`;
  $("recommendation").textContent = status.recommendation || "";

  const pill = $("status-pill");
  const alert = (status.risk_score || 0) >= (status.thresholds?.alert ?? 60);
  pill.textContent = alert ? "ALERT" : "MONITORING";
  pill.className = `pill ${alert ? "pill-alert" : "pill-ok"}`;

  const factors = status.factors || [];
  $("risk-factors").innerHTML = factors.length
    ? factors
        .map(
          (factor) => `
          <div class="factor">
            <span>${escapeHtml(factor.label)}</span>
            <small>+${factor.impact}</small>
            <div class="factor-bar"><i style="width:${Math.min(100, (factor.impact / 45) * 100)}%"></i></div>
          </div>`
        )
        .join("")
    : '<div class="empty">No contributing factors in the current window.</div>';
}

function renderCanaries(status) {
  const canaries = status.canaries || [];
  const armed = canaries.filter((canary) => canary.armed).length;
  $("canary-count").textContent = `${armed}/${canaries.length}`;
  $("canary-grid").innerHTML = canaries
    .map(
      (canary) => `
      <div class="canary ${canary.armed ? "" : "tampered"}">
        <span class="icon">${canary.armed ? "✓" : "!"}</span>
        <div style="min-width:0">
          <div class="name" title="${escapeHtml(canary.name)}">${escapeHtml(canary.name)}</div>
          <div class="state">${canary.armed ? "ARMED" : "TAMPERED"}</div>
        </div>
      </div>`
    )
    .join("");
}

function renderIncidents(status) {
  const incidents = status.incidents || [];
  $("incident-count").textContent = String(incidents.length);
  $("incident-list").innerHTML = incidents.length
    ? incidents
        .map(
          (incident) => `
          <div class="incident ${incident.level.toLowerCase()}">
            <div class="incident-top">
              <strong>${incident.score}% · ${escapeHtml(incident.level)}</strong>
              <span class="subtle">${timeAgo(incident.timestamp)}</span>
            </div>
            <div class="incident-path">${escapeHtml(incident.path)}</div>
            <div class="incident-factors">${(incident.factors || [])
              .slice(0, 3)
              .map((factor) => escapeHtml(factor.label))
              .join(" · ")}</div>
          </div>`
        )
        .join("")
    : '<div class="empty">No incidents detected.</div>';
}

function renderUploads(status) {
  const firewall = status.uploads?.firewall || {};
  const total = firewall.total_scanned || 0;
  const blocked = firewall.blocked || 0;
  $("upload-stats").textContent = `${total} scanned · ${blocked} blocked`;
}

function renderSnapshots() {
  const snapshots = state.snapshots;
  $("snapshot-count").textContent = String(snapshots.length);
  const select = $("restore-select");
  const previous = select.value;
  select.innerHTML = snapshots
    .map(
      (snapshot) =>
        `<option value="${escapeHtml(snapshot.id)}">${escapeHtml(snapshot.label)} · ${snapshot.files} files · ${fmtTime(snapshot.created_at)}</option>`
    )
    .join("");
  if (previous && snapshots.some((snapshot) => snapshot.id === previous)) {
    select.value = previous;
  }

  $("snapshot-list").innerHTML = snapshots.length
    ? snapshots
        .map(
          (snapshot) => `
          <div class="snapshot-item">
            <div class="incident-top">
              <strong>${escapeHtml(snapshot.label)}</strong>
              <span class="subtle">${fmtBytes(snapshot.total_bytes)}</span>
            </div>
            <div class="subtle">${snapshot.files} files · ${timeAgo(snapshot.created_at)} · ${escapeHtml(snapshot.id)}</div>
          </div>`
        )
        .join("")
    : '<div class="empty">No snapshots yet.</div>';
}

function renderAudit() {
  const audit = state.audit;
  if (!audit) return;
  const chain = audit.chain || {};
  $("audit-chain").textContent = chain.valid
    ? `chain: valid · ${chain.entries} entries`
    : `chain: broken at ${chain.broken_at}`;

  const entries = audit.entries || [];
  $("audit-list").innerHTML = entries.length
    ? entries
        .map(
          (entry) => `
          <div class="audit-entry">
            <code>${escapeHtml(entry.action)}</code>
            <span class="time">${fmtTime(entry.timestamp)}</span>
            <div class="details">${escapeHtml(String(entry.details).slice(0, 180))}</div>
          </div>`
        )
        .join("")
    : '<div class="empty">Ledger is empty.</div>';
}

function renderLayers(status) {
  $("layer-grid").innerHTML = (status.defense_layers || [])
    .map(
      (layer) => `
      <div class="layer">
        <strong>${escapeHtml(layer.name)}</strong>
        <span>${escapeHtml(layer.description)}</span>
      </div>`
    )
    .join("");
}

function renderSecurity(status) {
  const security = status.security || {};
  const counts = security.counts || {};
  const probes = counts.DECOY_PROBE || 0;
  const honeytokens = counts.HONEYTOKEN_USED || 0;
  const blockedLogins = counts.LOGIN_FAILED || 0;
  const throttled = counts.RATE_LIMITED || 0;
  const authEnforced = Boolean(security.auth_required);

  const tiles = [
    {
      label: "Operator auth",
      value: authEnforced ? "ENFORCED" : "DISABLED",
      ok: authEnforced,
      note: authEnforced ? "signed session + constant-time token" : "local demo mode",
    },
    {
      label: "Decoy probes",
      value: String(probes),
      ok: probes === 0,
      note: probes ? "fake surfaces were touched" : "no probes recorded",
    },
    {
      label: "Honeytokens used",
      value: String(honeytokens),
      ok: honeytokens === 0,
      note: honeytokens ? "decoy credential replayed" : "none replayed",
    },
    {
      label: "Failed logins",
      value: String(blockedLogins),
      ok: blockedLogins < 3,
      note: blockedLogins ? "rate-limited after 5" : "none",
    },
    {
      label: "Rate limited",
      value: String(throttled),
      ok: true,
      note: "per-client request budget",
    },
    {
      label: "AI advisor",
      value: security.ai_enabled ? "ONLINE" : "OFFLINE",
      ok: security.ai_enabled,
      note: security.ai_enabled ? "NVIDIA NIM · redacted data" : "add NVIDIA_API_KEY",
    },
  ];

  $("security-grid").innerHTML = tiles
    .map(
      (tile) => `
      <div class="security-tile ${tile.ok ? "ok" : "warn"}">
        <span>${escapeHtml(tile.label)}</span>
        <strong>${escapeHtml(tile.value)}</strong>
        <small>${escapeHtml(tile.note)}</small>
      </div>`
    )
    .join("");

  const events = (security.recent || []).slice(0, 6);
  $("security-feed").innerHTML = events.length
    ? events
        .map(
          (event) => `
          <div class="security-event sev-${escapeHtml(String(event.severity).toLowerCase())}">
            <code>${escapeHtml(event.kind)}</code>
            <span class="time">${fmtTime(event.timestamp)}</span>
            <span class="detail">${escapeHtml(
              event.detail?.path || event.detail?.client || "recorded"
            )}</span>
          </div>`
        )
        .join("")
    : '<div class="empty">No suspicious activity recorded.</div>';

  const pill = $("security-state");
  const alarmed = honeytokens > 0 || probes > 0;
  pill.textContent = alarmed ? "ATTENTION" : "HARDENED";
  pill.className = `pill ${alarmed ? "pill-alert" : "pill-ok"}`;
}

async function withBusy(button, task) {
  if (button.disabled) return;
  button.disabled = true;
  try {
    await task();
  } catch (error) {
    toast(error.message || "Request failed", "error");
  } finally {
    button.disabled = false;
  }
}

function setSimResult(text) {
  $("sim-result").textContent = text;
}

async function runBenign() {
  await withBusy($("btn-benign"), async () => {
    setSimResult("Running benign office workload…");
    const result = await api("/api/simulate/benign", { method: "POST" });
    setSimResult(
      `Benign edits touched ${result.files.length} files. Risk ${result.risk.score}% (${result.risk.level}).`
    );
    toast("Benign workload completed.", "ok");
    await refresh();
  });
}

async function runAttack() {
  await withBusy($("btn-attack"), async () => {
    setSimResult("Simulating high-entropy encryption and canary tampering…");
    const result = await api("/api/simulate/attack", { method: "POST" });
    const risk = result.risk || {};
    setSimResult(
      `Simulated attack touched ${result.affected.length} files. Risk ${risk.score}% (${risk.level}). Incident created: ${result.incidents.length > 0 ? "yes" : "no"}.`
    );
    toast(`Ransomware simulation detected at ${risk.score}%.`, "error");
    await refresh();
  });
}

async function createSnapshot() {
  await withBusy($("btn-snapshot"), async () => {
    const label = `checkpoint-${new Date().toISOString().slice(11, 19).replace(/:/g, "")}`;
    const result = await api(`/api/snapshots?label=${encodeURIComponent(label)}`, {
      method: "POST",
    });
    toast(`Snapshot ${result.id} created (${result.files} files).`, "ok");
    await refresh();
  });
}

async function restoreSnapshot(snapshotId) {
  const result = await api("/api/restore", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ snapshot_id: snapshotId || null }),
  });
  setSimResult(
    `Restored ${result.restored_count} files from ${result.snapshot}. Purged ${result.purged.length} encrypted artifacts.`
  );
  toast("Clean state restored and canaries re-armed.", "ok");
  await refresh();
}

async function restoreLatest() {
  await withBusy($("btn-restore"), async () => {
    await restoreSnapshot(null);
  });
}

async function restoreSelected() {
  await withBusy($("btn-restore-selected"), async () => {
    await restoreSnapshot($("restore-select").value || null);
  });
}

async function containProcess() {
  await withBusy($("btn-contain"), async () => {
    const raw = $("contain-pid").value.trim();
    const pid = raw ? Number(raw) : null;
    const result = await api("/api/contain", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        pid,
        process: null,
        reason: "Manual containment from dashboard",
      }),
    });
    setSimResult(`Containment: ${result.status}. ${result.detail}`);
    toast(`Containment: ${result.status}`, result.status === "FAILED" ? "error" : "ok");
    await refresh();
  });
}

async function uploadFiles() {  const input = $("file-input");
  if (!input.files.length) {
    toast("Choose at least one file.", "error");
    return;
  }
  await withBusy($("upload-btn"), async () => {
    let safe = 0;
    let blocked = 0;
    for (const file of Array.from(input.files)) {
      $("upload-status").textContent = `Scanning ${file.name} (${fmtBytes(file.size)})…`;
      const form = new FormData();
      form.append("file", file, file.name);
      try {
        const result = await api("/api/upload", { method: "POST", body: form });
        safe += 1;
        $("upload-status").textContent = `✅ ${result.filename} · ${result.scan_status} · AES-256-GCM`;
      } catch (error) {
        blocked += 1;
        const threats = (error.payload?.threats || []).join("; ");
        $("upload-status").textContent = `⛔ ${file.name} · ${threats || error.message}`;
      }
    }
    toast(`${safe} uploaded, ${blocked} blocked.`, blocked ? "error" : "ok");
    input.value = "";
    await refresh();
  });
}

async function explainIncident() {
  await withBusy($("btn-explain"), async () => {
    const latest = state.status?.incidents?.[0];
    if (!latest && !state.audit?.entries?.length) {
      toast("Run the attack simulation first.", "error");
      return;
    }
    $("ai-result").textContent = "Asking the NVIDIA advisor for a redacted summary…";
    const result = await api("/api/ai/explain", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ incident_id: latest?.id || null }),
    });
    if (result.text) {
      $("ai-result").textContent = `${result.text}\n\nmodel: ${result.model}`;
    } else {
      $("ai-result").textContent =
        result.error || "The AI advisor returned no explanation.";
    }
  });
}

async function logout() {
  const button = $("btn-logout");
  button.disabled = true;
  try {
    await fetch("/api/auth/logout", { method: "POST" });
  } catch {
    /* redirect regardless */
  }
  location.replace("/login");
}

function connectWebSocket() {
  const protocol = location.protocol === "https:" ? "wss" : "ws";
  const socket = new WebSocket(`${protocol}://${location.host}/ws`);

  socket.onopen = () => {
    $("ws-dot").className = "dot online";
    $("ws-label").textContent = "live";
  };
  socket.onclose = () => {
    $("ws-dot").className = "dot offline";
    $("ws-label").textContent = "reconnecting";
    setTimeout(connectWebSocket, 2000);
  };
  socket.onerror = () => {
    $("ws-dot").className = "dot offline";
  };
  socket.onmessage = (event) => {
    try {
      const message = JSON.parse(event.data);
      if (message.type === "status" && message.data) {
        state.status = message.data;
        render();
      }
      refresh();
    } catch {
      /* ignore malformed frames */
    }
  };
}

function tickClock() {
  $("clock").textContent = new Date().toLocaleTimeString();
}

document.addEventListener("DOMContentLoaded", () => {
  $("btn-benign").addEventListener("click", runBenign);
  $("btn-attack").addEventListener("click", runAttack);
  $("btn-snapshot").addEventListener("click", createSnapshot);
  $("btn-restore").addEventListener("click", restoreLatest);
  $("btn-restore-selected").addEventListener("click", restoreSelected);
  $("btn-contain").addEventListener("click", containProcess);
  $("upload-btn").addEventListener("click", uploadFiles);
  $("btn-explain").addEventListener("click", explainIncident);
  $("btn-logout").addEventListener("click", logout);

  tickClock();
  setInterval(tickClock, 1000);
  setInterval(() => {
    if (!state.refreshing) refresh();
  }, 2000);

  connectWebSocket();
  refresh();
});
