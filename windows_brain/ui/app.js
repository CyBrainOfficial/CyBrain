(() => {
  const SAVED_TARGETS_KEY = "vexora_saved_targets_v1";

  const state = {
    engineMode: "full", // passive | active | full
    running: false,
    runsList: [],
    portfolioData: null,
    selectedRunId: null,
    currentReport: null,
    selectedCategory: "ALL",
    surfaceRows: [],
    showAllFindings: false,
    eventSource: null,
    lastSeq: 0,
    logs: [],
    logFilter: "all",
    timerInterval: null,
    scanStartMs: 0,
    // Passive Posture tab
    passiveModFilter: "ALL",
    passiveSevFilter: "ALL",
    passiveSearch: "",
    // History
    historyRiskFilter: "ALL",
    checkedRuns: new Set(),
    // AI Workbench
    aiSevFilter: "ALL",
    aiHideTriaged: false,
    aiShowAllQueue: false,
    aiStageFilter: "ALL",
    aiShowSkipped: false,
    // Graph
    graphRawNodes: [],
    graphRawEdges: [],
    graphDensity: "focus", // focus | full
    graphLayout: "flow",   // flow | radial | rings
    graphHops: 1,          // 1 | 2
    graphHiddenTypes: new Set(),
    graphSearchQuery: "",
    graphShowAttackPath: false,
    graphAttackPathNodes: new Set(),
    graphAttackPathEdges: new Set(),
    graphHoveredId: null,
    graphSelectedId: null,
    graphZoom: 1,
    graphPanX: 0,
    graphPanY: 0,
    graphDragging: false,
    graphDragMoved: false,
    graphDragStartX: 0,
    graphDragStartY: 0,
    graphNodesPos: [],
    graphEdgesPos: [],
    graphLanesMeta: [],
    graphAdj: new Map(),
    graphNodeMap: new Map(),
    graphBounds: { minX: 0, minY: 0, maxX: 800, maxY: 500 },
    graphCanvasW: 900,
    graphCanvasH: 560,
  };

  const $ = (id) => document.getElementById(id);
  const esc = (s) =>
    String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");

  const STAGE_ORDER = ["passive", "triage", "subfinder", "nmap", "whatweb", "httpx", "katana", "dirsearch", "secretfinder", "merge"];
  const STAGE_LABELS = {
    passive: "Running 5-module passive audit",
    triage: "Passive triage",
    subfinder: "Finding subdomains",
    nmap: "Scanning open ports",
    whatweb: "Detecting tech stack",
    httpx: "Checking live assets",
    katana: "Crawling endpoints",
    dirsearch: "Finding hidden paths",
    secretfinder: "Scanning JS secrets",
    merge: "Building summary",
  };

  const PASSIVE_MOD_META = {
    test_01_secrets: { icon: "🔑", title: "Secrets & Tokens", short: "Secrets" },
    test_02_frontend_libs: { icon: "📦", title: "Frontend Libs & CVEs", short: "JS Libraries" },
    test_03_cookies: { icon: "🍪", title: "Cookie Security", short: "Cookies" },
    test_05_security_headers: { icon: "🛡️", title: "Security Headers & CSP", short: "Headers / CSP" },
    test_08_cors: { icon: "🌐", title: "CORS Policy", short: "CORS" },
  };

  const CLASS_LABELS = {
    idor: "IDOR",
    sqli: "SQL Injection",
    xss: "XSS",
    ssrf: "SSRF",
    path_traversal_lfi: "Path Traversal / LFI",
    cmd_injection_ssti: "Cmd Injection / SSTI",
    file_upload: "File Upload",
    business_logic: "Business Logic",
    sensitive_exposure_privesc: "Sensitive Exposure / PrivEsc",
    pii_and_sensitive_endpoints: "PII & Sensitive Endpoints",
    auth_jwt_tokens: "Auth / JWT Tokens",
    cors_targets: "CORS Targets",
  };

  const HIGH_RISK_CLASSES = new Set([
    "sqli",
    "cmd_injection_ssti",
    "ssrf",
    "path_traversal_lfi",
    "sensitive_exposure_privesc",
    "auth_jwt_tokens",
  ]);

  const TYPE_COLORS = {
    Host: "#ff2a4d",
    Domain: "#3b82f6",
    Subdomain: "#6366f1",
    Service: "#f59e0b",
    Port: "#f59e0b",
    WebApp: "#22d3ee",
    LiveURL: "#38bdf8",
    Technology: "#14b8a6",
    Endpoint: "#10b981",
    URL: "#10b981",
    Form: "#ec4899",
    HiddenPath: "#fb923c",
    Parameter: "#a855f7",
    Secret: "#ff1744",
    DefenseFlaw: "#eab308",
    Finding: "#f43f5e",
  };

  const TYPE_PRIORITY = {
    Host: 0, Domain: 0, Subdomain: 1,
    Service: 2, WebApp: 2,
    LiveURL: 3, Technology: 3,
    Secret: 4, DefenseFlaw: 4, HiddenPath: 5,
    Form: 6, Parameter: 7, Endpoint: 8, URL: 8,
  };

  const FLOW_LANES = [
    { key: "infra", title: "INFRASTRUCTURE", types: new Set(["Host", "Domain", "Subdomain"]) },
    { key: "apps", title: "SERVICES & APPS", types: new Set(["Service", "Port", "WebApp"]) },
    { key: "stack", title: "RUNTIME & STACK", types: new Set(["LiveURL", "Technology"]) },
    { key: "surface", title: "ATTACK SURFACE", types: new Set(["HiddenPath", "Form", "Endpoint", "URL"]) },
    { key: "findings", title: "FINDINGS & PARAMS", types: new Set(["Secret", "DefenseFlaw", "Finding", "Parameter"]) },
  ];

  const DECISION_META = {
    post_triage: { icon: "🛡️", title: "Passive Triage Strategy", sub: "post_triage" },
    post_subfinder: { icon: "🌐", title: "Subdomain Prioritization", sub: "post_subfinder" },
    post_nmap: { icon: "🛰️", title: "Service Risk Ranking", sub: "post_nmap" },
    post_httpx: { icon: "⚡", title: "Live Asset Selection", sub: "post_httpx" },
    post_katana: { icon: "🕷️", title: "Endpoint & Vector Mapping", sub: "post_katana" },
    post_dirsearch: { icon: "📂", title: "Critical Hidden Paths", sub: "post_dirsearch" },
    post_secretfinder: { icon: "🔑", title: "Exposed Secrets Impact", sub: "post_secretfinder" },
    post_recon: { icon: "🎯", title: "Priority Attack Vector", sub: "post_recon" },
  };

  const PILL_W = 148;
  const PILL_H = 26;
  const PILL_GAP_Y = 6;
  const LANE_PITCH_X = 186;

  // --- Helpers ---
  function extractHost(url) {
    try {
      const u = new URL(url.includes("://") ? url : `http://${url}`);
      return u.hostname || "";
    } catch {
      return "";
    }
  }
  function isIpAddress(h) {
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(h) || h === "localhost" || h.includes(":");
  }
  function runKeyOf(r) {
    return r.dir_name || r.run_id || "";
  }
  function riskColor(level) {
    if (level === "Critical") return "#ff2a4d";
    if (level === "High") return "#fb7185";
    if (level === "Medium") return "#f59e0b";
    return "#22c55e";
  }
  function riskPillHtml(level) {
    const raw = String(level || "info").trim();
    const low = raw.toLowerCase();
    let cls = "info";
    if (low.includes("crit")) cls = "critical";
    else if (low.includes("high") || low.includes("exposure") || low.includes("privilege") || low.includes("sqli") || low.includes("ssrf")) cls = "high";
    else if (low.includes("med") || low.includes("idor") || low.includes("xss")) cls = "medium";
    else if (low.includes("low")) cls = "low";
    return `<span class="risk-pill ${cls}">${esc(raw)}</span>`;
  }
  function inferReportMode(report) {
    const m = String(report?.scan_mode || "").toLowerCase();
    if (m === "passive" || m === "active" || m === "full") return m;
    const art = report?.artifact_status || {};
    const activeKeys = ["nmap", "whatweb", "subfinder", "httpx", "katana", "dirsearch", "secretfinder"];
    const anyActive = activeKeys.some((k) => art[k] && art[k] !== "skipped");
    if (report?.passive_scan || report?.intel_brief) return anyActive ? "full" : "passive";
    return "active";
  }
  function modePillHtml(mode) {
    const m = String(mode || "full").toLowerCase();
    const lbl = m === "passive" ? "PASSIVE" : m === "active" ? "ACTIVE" : "UNIFIED";
    const cls = m === "passive" ? "passive" : m === "active" ? "active" : "full";
    return `<span class="mode-pill ${cls}">${lbl}</span>`;
  }
  function gradeClass(grade) {
    const g = String(grade || "").toUpperCase();
    if (g.startsWith("A") || g.startsWith("B")) return "g-good";
    if (g.startsWith("C")) return "g-mid";
    return "g-bad";
  }
  function gradePillHtml(grade, score) {
    if (!grade || grade === "N/A") return "";
    const sc = typeof score === "number" ? ` · ${score}` : "";
    return `<span class="grade-pill ${gradeClass(grade)}">Grade ${esc(grade)}${sc}</span>`;
  }
  function copyText(text, btn) {
    navigator.clipboard?.writeText(text).then(() => {
      if (!btn) return;
      const prev = btn.textContent;
      btn.textContent = "✓";
      setTimeout(() => (btn.textContent = prev), 900);
    }).catch(() => {});
  }
  function downloadBlob(content, filename, mime) {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([content], { type: mime }));
    a.download = filename;
    a.click();
  }
  function csvCell(v) {
    const s = String(v ?? "");
    return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  }

  // --- Navigation ---
  function switchView(name) {
    document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.view === name));
    document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${name}`));
    if (name === "results") {
      loadRunsList();
      if ($("sub-graph").classList.contains("active")) setTimeout(() => buildAndDrawGraph(true), 50);
    }
    if (name === "portfolio") loadPortfolio();
    if (name === "history") renderHistoryTable();
  }

  function switchSubTab(name) {
    document.querySelectorAll(".sub-tab").forEach((b) => b.classList.toggle("active", b.dataset.subtab === name));
    document.querySelectorAll(".sub-pane").forEach((p) => p.classList.toggle("active", p.id === `sub-${name}`));
    if (name === "graph") setTimeout(() => buildAndDrawGraph(true), 50);
  }

  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });
  document.querySelectorAll(".sub-tab").forEach((btn) => {
    btn.addEventListener("click", () => switchSubTab(btn.dataset.subtab));
  });
  $("btnViewAllRuns").addEventListener("click", () => switchView("results"));
  $("btnJumpPortfolio").addEventListener("click", () => switchView("portfolio"));
  $("btnNewScanFromPortfolio").addEventListener("click", () => switchView("scan"));
  $("kpiGraphCard").addEventListener("click", () => switchSubTab("graph"));

  // Keyboard shortcuts
  document.addEventListener("keydown", (e) => {
    const tag = (e.target.tagName || "").toLowerCase();
    const typing = tag === "input" || tag === "textarea" || tag === "select";
    if (e.key === "Escape") {
      if ($("compareModal").style.display !== "none") $("compareModal").style.display = "none";
      else if (state.graphSelectedId) unlockInspector();
      return;
    }
    if (typing) return;
    if (e.key === "1") switchView("scan");
    else if (e.key === "2") switchView("results");
    else if (e.key === "3") switchView("portfolio");
    else if (e.key === "4") switchView("history");
    else if (e.key === "/" && $("view-results").classList.contains("active")) {
      e.preventDefault();
      if ($("sub-graph").classList.contains("active")) $("graphSearch").focus();
      else {
        switchSubTab("findings");
        $("surfaceSearch").focus();
      }
    }
  });

  // --- Saved Targets (localStorage — zero hardcoded labs!) ---
  function getSavedTargets() {
    try {
      const raw = JSON.parse(localStorage.getItem(SAVED_TARGETS_KEY) || "[]");
      return Array.isArray(raw) ? raw.filter((s) => typeof s === "string" && s.trim()) : [];
    } catch {
      return [];
    }
  }
  function saveTargets(list) {
    try {
      localStorage.setItem(SAVED_TARGETS_KEY, JSON.stringify(list.slice(0, 12)));
    } catch {}
  }
  function populateTargetInputs(url) {
    $("inTarget").value = url;
    const h = extractHost(url);
    if (h) {
      if (!$("inWebOnly").checked) $("inHost").value = h;
      if (!isIpAddress(h)) $("inDomain").value = h.replace(/^www\./, "");
      else $("inDomain").value = "";
    }
  }
  function renderSavedTargets() {
    const bar = $("savedTargetsBar");
    const list = getSavedTargets();
    if (!list.length) {
      bar.innerHTML = `<span class="saved-tip">Tip: Enter any target URL or internal IP and click "+ Save" to pin it for quick re-scans.</span>`;
      return;
    }
    bar.innerHTML = list.map((t, i) => `
      <span class="saved-chip" data-pick-idx="${i}">
        <span>${esc(t)}</span>
        <button type="button" class="saved-chip-rm" data-rm-idx="${i}" title="Remove saved target">×</button>
      </span>
    `).join("");

    bar.querySelectorAll("[data-pick-idx]").forEach((el) => {
      el.addEventListener("click", (e) => {
        if (e.target.classList.contains("saved-chip-rm")) return;
        const val = list[Number(el.dataset.pickIdx)];
        if (val) populateTargetInputs(val);
      });
    });
    bar.querySelectorAll("[data-rm-idx]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        const next = list.filter((_, idx) => idx !== Number(btn.dataset.rmIdx));
        saveTargets(next);
        renderSavedTargets();
      });
    });
  }

  $("btnSaveTarget").addEventListener("click", () => {
    const val = $("inTarget").value.trim();
    if (!val) return;
    const list = getSavedTargets();
    if (!list.includes(val)) {
      list.unshift(val);
      saveTargets(list);
      renderSavedTargets();
    }
  });

  $("inTarget").addEventListener("input", (e) => {
    const val = e.target.value.trim();
    const h = extractHost(val);
    if (h) {
      if (!$("inWebOnly").checked) $("inHost").value = h;
      if (!isIpAddress(h)) $("inDomain").value = h.replace(/^www\./, "");
    }
  });

  // Engine Mode cards (Passive Only | Active Only | Full Unified)
  function setEngineMode(engine) {
    state.engineMode = engine;
    document.querySelectorAll(".mode-card[data-engine]").forEach((c) => {
      c.classList.toggle("active", c.dataset.engine === engine);
    });
    const pWrap = $("passiveOptionsWrap");
    const aWrap = $("activeOptionsWrap");
    const pAi = $("passiveAiWrap");
    if (pWrap) pWrap.style.display = engine === "active" ? "none" : "block";
    if (aWrap) aWrap.style.display = engine === "passive" ? "none" : "grid";
    if (pAi) pAi.style.display = engine === "passive" ? "flex" : "none";

    const btn = $("btnLaunch");
    if (btn) {
      if (engine === "passive") btn.innerHTML = "&#9654; Launch Passive Audit";
      else if (engine === "active") btn.innerHTML = "&#9654; Launch Active Recon";
      else btn.innerHTML = "&#9654; Launch Unified Pipeline (Passive → Active)";
    }
  }
  document.querySelectorAll(".mode-card[data-engine]").forEach((card) => {
    card.addEventListener("click", () => setEngineMode(card.dataset.engine));
  });

  function populatePassiveDropdown(files, selectedVal = "live") {
    const sel = $("inPassive");
    if (!sel) return;
    sel.innerHTML = "";
    sel.add(new Option("⚡ Run Live 5-Module Passive Scanner automatically", "live"));
    (files || []).forEach((f) => sel.add(new Option(`📄 Use saved JSON: ${f}`, f)));
    if (Array.from(sel.options).some((o) => o.value === selectedVal)) {
      sel.value = selectedVal;
    }
  }

  // Passive JSON Upload
  $("inPassiveUpload").addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const statusEl = $("uploadStatus");
    statusEl.style.color = "var(--cyan)";
    statusEl.textContent = "Uploading...";
    try {
      const fd = new FormData();
      fd.append("file", file);
      const res = await fetch("/api/passive/upload", { method: "POST", body: fd });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        statusEl.style.color = "var(--rose)";
        statusEl.textContent = data.error || "Upload failed.";
        return;
      }
      populatePassiveDropdown(data.passive_files || [], data.filename);
      statusEl.style.color = "var(--emerald)";
      statusEl.textContent = `Uploaded & selected: ${data.filename}`;
    } catch (err) {
      statusEl.style.color = "var(--rose)";
      statusEl.textContent = `Error: ${err}`;
    } finally {
      e.target.value = "";
    }
  });

  // --- Stepper & Timer ---
  function updateStepperEl(stepperId, stagesObj) {
    const container = $(stepperId);
    if (!container) return;
    container.querySelectorAll(".step").forEach((el) => {
      const k = el.dataset.stage;
      const st = (stagesObj && stagesObj[k]) || "idle";
      el.classList.remove("running", "done", "failed", "skipped");
      if (st !== "idle") el.classList.add(st);
      const stEl = el.querySelector(".step-state");
      if (stEl) stEl.textContent = st;
    });
  }
  function formatElapsed(ms) {
    const sec = Math.max(0, Math.floor(ms / 1000));
    return `${String(Math.floor(sec / 60)).padStart(2, "0")}:${String(sec % 60).padStart(2, "0")}`;
  }
  function startTimer(startedIso) {
    stopTimer();
    const parsed = startedIso ? Date.parse(startedIso) : NaN;
    state.scanStartMs = Number.isFinite(parsed) ? parsed : Date.now();
    $("progressTimer").textContent = formatElapsed(Date.now() - state.scanStartMs);
    state.timerInterval = setInterval(() => {
      $("progressTimer").textContent = formatElapsed(Date.now() - state.scanStartMs);
    }, 1000);
  }
  function stopTimer() {
    if (state.timerInterval) {
      clearInterval(state.timerInterval);
      state.timerInterval = null;
    }
  }
  function setRunningUI(isRunning, startedAt = null) {
    state.running = isRunning;
    $("btnLaunch").style.display = isRunning ? "none" : "block";
    $("btnStop").style.display = isRunning ? "block" : "none";
    $("globalStatus").classList.toggle("running", isRunning);
    $("globalStatusText").textContent = isRunning ? "Scanning..." : "Ready";
    if (isRunning && !state.timerInterval) startTimer(startedAt);
    if (!isRunning) stopTimer();
  }
  function updateProgress(stages, activeStage, done = false, exitCode = null) {
    if (!stages) return;
    $("progressCard").style.display = "block";
    updateStepperEl("liveStepper", stages);
    let finishedCount = 0;
    STAGE_ORDER.forEach((k) => {
      const st = stages[k] || "idle";
      if (st === "done" || st === "skipped" || st === "failed") finishedCount++;
    });
    const pct = done ? 100 : Math.min(95, Math.round((finishedCount / STAGE_ORDER.length) * 100));
    $("progressFill").style.width = `${pct}%`;
    if (done) {
      $("progressTitle").textContent = exitCode === 0 ? "Assessment Complete" : `Assessment Finished (code ${exitCode})`;
      $("progressMeta").textContent = "100%";
      $("btnOpenResults").style.display = "inline-block";
    } else {
      $("progressTitle").textContent = STAGE_LABELS[activeStage] ? `${STAGE_LABELS[activeStage]}...` : "Running assessment...";
      $("progressMeta").textContent = `${pct}%`;
      $("btnOpenResults").style.display = "none";
    }
  }

  // --- Logs ---
  function matchesLogFilter(level) {
    return state.logFilter === "all" || level === state.logFilter;
  }
  function appendLogToBox(box, entry) {
    if (!box) return;
    const div = document.createElement("div");
    div.className = `log-line ${entry.level}`;
    div.innerHTML = `<span class="ts">[${esc(entry.ts)}]</span>${esc(entry.text)}`;
    box.appendChild(div);
    if ($("logAutoScroll").checked || box.id === "miniConsoleBox") box.scrollTop = box.scrollHeight;
  }
  function appendLog(text, level = "info", ts = "") {
    const entry = { text: String(text ?? ""), level, ts: ts || new Date().toTimeString().slice(0, 8) };
    state.logs.push(entry);
    if (state.logs.length > 1800) state.logs.shift();
    if (matchesLogFilter(level)) appendLogToBox($("consoleBox"), entry);
    appendLogToBox($("miniConsoleBox"), entry);
    if (entry.text.trim() && !/^[┌│└─]+/.test(entry.text.trim())) {
      $("progressLastLine").textContent = entry.text.trim().slice(0, 95);
    }
  }
  $("logFilterRow").querySelectorAll(".cat-pill").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.logFilter = btn.dataset.logfilter;
      $("logFilterRow").querySelectorAll(".cat-pill").forEach((b) => b.classList.toggle("active", b === btn));
      const box = $("consoleBox");
      box.innerHTML = "";
      state.logs.forEach((e) => { if (matchesLogFilter(e.level)) appendLogToBox(box, e); });
    });
  });
  $("btnClearLog").addEventListener("click", () => { state.logs = []; $("consoleBox").innerHTML = ""; $("miniConsoleBox").innerHTML = ""; });
  $("btnDownloadLog").addEventListener("click", () => {
    downloadBlob(state.logs.map((l) => `[${l.ts}] [${l.level.toUpperCase()}] ${l.text}`).join("\n"), `cybrain_${state.selectedRunId || "live"}.log`, "text/plain");
  });
  $("btnToggleMiniLog").addEventListener("click", () => {
    const mini = $("miniConsoleBox");
    const open = mini.style.display === "none";
    mini.style.display = open ? "block" : "none";
    $("btnToggleMiniLog").textContent = open ? "Hide Console" : "View Live Console";
    if (open) mini.scrollTop = mini.scrollHeight;
  });
  $("btnOpenResults").addEventListener("click", async () => {
    switchView("results");
    if (state.selectedRunId) await loadRunDetail(state.selectedRunId);
    switchSubTab("overview");
  });

  // --- Launch & Stop ---
  $("btnLaunch").addEventListener("click", async () => {
    const rawTarget = $("inTarget").value.trim();
    if (!rawTarget) {
      $("inTarget").focus();
      $("inTarget").style.borderColor = "var(--red)";
      return;
    }
    const url = /^https?:\/\//i.test(rawTarget) ? rawTarget : `https://${rawTarget}`;
    const webOnly = $("inWebOnly").checked;
    const host = webOnly ? "" : ($("inHost").value.trim() || extractHost(url));
    const domain = $("inDomain").value.trim();
    const depth = $("inActiveDepth") ? $("inActiveDepth").value : "full";

    const payload = {
      lab: false,
      engine_mode: state.engineMode,
      domain,
      host,
      url,
      skip_triage: state.engineMode === "active",
      skip_ai_triage: state.engineMode === "passive" && !$("inPassiveAi").checked,
      skip_web_recon: state.engineMode !== "passive" && depth === "surface",
      httpx_limit: parseInt($("inHttpxLimit").value || "30", 10),
      passive: state.engineMode === "active" ? "none" : ($("inPassive").value || "live"),
    };

    state.logs = [];
    $("consoleBox").innerHTML = "";
    $("miniConsoleBox").innerHTML = "";
    $("progressCard").style.display = "block";
    $("progressFill").style.width = "5%";
    $("progressTitle").textContent = "Launching assessment...";
    $("progressMeta").textContent = "0%";
    $("btnOpenResults").style.display = "none";

    try {
      const res = await fetch("/api/runs/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) {
        $("progressTitle").textContent = data.error || "Could not start assessment";
        setRunningUI(false);
      } else {
        setRunningUI(true);
      }
    } catch (err) {
      $("progressTitle").textContent = `Error: ${err}`;
      setRunningUI(false);
    }
  });
  $("btnStop").addEventListener("click", async () => {
    await fetch("/api/runs/stop", { method: "POST" });
  });

  // --- SSE ---
  function connectStream() {
    if (state.eventSource) state.eventSource.close();
    const es = new EventSource(`/api/runs/stream?since=${state.lastSeq}`);
    state.eventSource = es;

    es.addEventListener("status", (e) => {
      const d = JSON.parse(e.data);
      setRunningUI(Boolean(d.running), d.started_at);
      if (d.running || (d.stages && Object.values(d.stages).some((v) => v !== "idle"))) {
        updateProgress(d.stages, d.active_stage, !d.running, d.exit_code);
      }
      if (d.run_id && d.running) state.selectedRunId = d.run_id;
    });
    es.addEventListener("log", (e) => {
      const d = JSON.parse(e.data);
      if (typeof d.seq === "number" && d.seq > state.lastSeq) state.lastSeq = d.seq;
      appendLog(d.text, d.level || "info", d.ts);
    });
    es.addEventListener("system", (e) => {
      const d = JSON.parse(e.data);
      if (typeof d.seq === "number" && d.seq > state.lastSeq) state.lastSeq = d.seq;
      appendLog(d.text, "system", d.ts);
    });
    es.addEventListener("done", async (e) => {
      const data = JSON.parse(e.data);
      if (typeof data.seq === "number" && data.seq > state.lastSeq) state.lastSeq = data.seq;
      appendLog(data.text, data.exit_code === 0 ? "success" : "error", data.ts);
      setRunningUI(false);
      try {
        const latest = await (await fetch("/api/status")).json();
        updateProgress(latest.stages, "merge", true, data.exit_code);
      } catch {
        updateProgress(Object.fromEntries(STAGE_ORDER.map((k) => [k, "done"])), "merge", true, data.exit_code);
      }
      if (data.run_id) state.selectedRunId = data.run_id;
      await loadRunsList();
      if ($("view-portfolio").classList.contains("active")) loadPortfolio();
    });
  }

  // --- Status, Runs, Portfolio ---
  async function loadStatus() {
    try {
      const data = await (await fetch("/api/status")).json();
      populatePassiveDropdown(data.passive_files || [], "live");
      const model = (data.env?.ollama_model || "qwen2.5").replace("ollama/", "");
      const scannerHost = (data.env?.kali_mcp_url || "").replace(/^https?:\/\//, "").replace(/\/sse$/, "");
      $("chipModel").textContent = model;
      $("chipKali").textContent = scannerHost || "Scanner";
      $("envHint").textContent = `Passive 5-Module Engine · Local AI (${model}) · Active Scanner (${scannerHost || "connected"})`;
      setRunningUI(Boolean(data.running), data.started_at);
    } catch {
      $("envHint").textContent = "Backend unreachable";
    }
  }

  function renderRecentScans(runs) {
    const grid = $("recentScansGrid");
    if (!runs.length) {
      grid.innerHTML = `<div class="empty">No assessments yet. Enter a target above to run your first scan.</div>`;
      return;
    }
    grid.innerHTML = runs.slice(0, 4).map((r) => {
      const secrets = (r.js_secrets || 0) + (r.exposed_secrets || 0);
      const key = runKeyOf(r);
      return `
        <div class="recent-card" data-open-run="${esc(key)}">
          <div class="recent-top">
            <div class="recent-url">${esc(r.target_url || r.target_domain || r.run_id)}</div>
            ${riskPillHtml(`${r.exposure_score ?? 0} ${r.risk_level || ""}`.trim())}
          </div>
          <div class="recent-meta">
            <span>${esc(r.run_id)}</span>
            <span>${esc(r.timestamp)}</span>
          </div>
          <div class="recent-badges">
            ${modePillHtml(r.scan_mode)}
            ${gradePillHtml(r.passive_grade, r.passive_score)}
            <span class="badge ${r.tools_ok === r.tools_total ? "ok" : "warn"}">Tools ${r.tools_ok}/${r.tools_total}</span>
            <span class="badge ${secrets > 0 ? "red" : ""}">Secrets ${secrets}</span>
          </div>
        </div>
      `;
    }).join("");
    grid.querySelectorAll("[data-open-run]").forEach((card) => {
      card.addEventListener("click", async () => {
        state.selectedRunId = card.dataset.openRun;
        switchView("results");
        await loadRunDetail(card.dataset.openRun);
        switchSubTab("overview");
      });
    });
  }

  async function loadRunsList() {
    const data = await (await fetch("/api/runs")).json();
    const runs = data.runs || [];
    state.runsList = runs;
    $("navRunsCount").textContent = runs.length;
    const uniqueAssets = new Set(runs.map((r) => (r.target_url || r.target_host || r.target_domain || r.run_id).replace(/\/$/, "").toLowerCase()));
    $("navAssetsCount").textContent = uniqueAssets.size;
    renderRecentScans(runs);
    renderHistoryTable();

    const sel = $("runSelect");
    sel.innerHTML = "";
    if (!runs.length) {
      sel.add(new Option("No assessments yet", ""));
      return;
    }
    runs.forEach((r) => {
      sel.add(new Option(`${r.target_url || r.target_domain || r.run_id} (${r.timestamp})`, runKeyOf(r)));
    });
    const chosen = runs.find((r) => runKeyOf(r) === state.selectedRunId || r.run_id === state.selectedRunId) || runs[0];
    const chosenKey = runKeyOf(chosen);
    sel.value = chosenKey;
    await loadRunDetail(chosenKey);
  }

  $("runSelect").addEventListener("change", (e) => { if (e.target.value) loadRunDetail(e.target.value); });
  $("btnRefreshRuns").addEventListener("click", loadRunsList);

  async function loadRunDetail(runKey) {
    state.selectedRunId = runKey;
    const res = await fetch(`/api/runs/${encodeURIComponent(runKey)}`);
    if (!res.ok) return;
    const report = await res.json();
    state.currentReport = report;
    renderReport(report);
  }

  // --- Portfolio (Assets & Exposure) ---
  async function loadPortfolio() {
    try {
      const data = await (await fetch("/api/portfolio")).json();
      state.portfolioData = data;
      const s = data.summary || {};
      $("navAssetsCount").textContent = s.total_assets ?? 0;
      $("pAssets").textContent = s.total_assets ?? 0;
      $("pScans").textContent = s.total_scans ?? 0;
      $("pAvgScore").textContent = `${s.avg_exposure_score ?? 0}`;
      $("pSecrets").textContent = s.total_secrets ?? 0;
      $("pVectors").textContent = s.total_attack_vectors ?? 0;

      const assets = data.assets || [];
      const tbody = $("portfolioAssetsBody");
      if (!assets.length) {
        tbody.innerHTML = `<tr><td colspan="9" class="empty">No assets assessed yet.</td></tr>`;
      } else {
        tbody.innerHTML = assets.map((a) => {
          const col = riskColor(a.risk_level);
          return `
            <tr>
              <td>
                <div class="mono" style="font-weight:700;color:#fff;">${esc(a.target)}</div>
                <div style="display:flex;gap:5px;align-items:center;margin-top:3px;flex-wrap:wrap;">
                  ${modePillHtml(a.scan_mode)}
                  ${gradePillHtml(a.passive_grade, a.passive_score)}
                  <span class="mono-muted">${a.scan_count} scan${a.scan_count === 1 ? "" : "s"} · Tools ${a.tools_ok}/${a.tools_total}</span>
                </div>
              </td>
              <td>
                <div class="mini-risk-cell">
                  <div class="mini-risk-bar"><div class="mini-risk-fill" style="width:${a.exposure_score}%;background:${col};"></div></div>
                  <span class="mono" style="font-weight:800;color:${col};">${a.exposure_score}</span>
                  ${riskPillHtml(a.risk_level)}
                </div>
              </td>
              <td class="mono">${a.services}</td>
              <td class="mono">${a.crawled_urls}</td>
              <td class="mono">${a.hidden_paths}</td>
              <td class="mono" style="color:${a.secrets ? "#ff8fa3" : "var(--dim)"};font-weight:700;">${a.secrets}</td>
              <td>${a.top_class ? `<span class="badge cyan">${esc(CLASS_LABELS[a.top_class] || a.top_class)}</span>` : `<span class="mono-muted">—</span>`}</td>
              <td class="mono-muted nowrap">${esc(a.timestamp)}</td>
              <td>
                <div class="row-actions">
                  <button class="btn-subtle xs" data-p-inspect="${esc(a.dir_name)}">Inspect</button>
                  <button class="btn-accent xs" data-p-rescan="${esc(a.target)}">Re-Scan</button>
                </div>
              </td>
            </tr>
          `;
        }).join("");

        tbody.querySelectorAll("[data-p-inspect]").forEach((b) => {
          b.addEventListener("click", async () => {
            state.selectedRunId = b.dataset.pInspect;
            switchView("results");
            await loadRunDetail(b.dataset.pInspect);
            switchSubTab("overview");
          });
        });
        tbody.querySelectorAll("[data-p-rescan]").forEach((b) => {
          b.addEventListener("click", () => {
            populateTargetInputs(b.dataset.pRescan);
            switchView("scan");
          });
        });
      }

      // Global Attack Class Chart
      const clsEntries = Object.entries(data.global_attack_classes || {});
      const clsBox = $("portfolioClassChart");
      if (!clsEntries.length) clsBox.innerHTML = `<div class="empty">No attack classes recorded.</div>`;
      else {
        const maxV = Math.max(1, ...clsEntries.map(([, v]) => v));
        clsBox.innerHTML = clsEntries.map(([k, v]) => `
          <div class="hbar-row">
            <div class="hbar-label">${esc(CLASS_LABELS[k] || k)}</div>
            <div class="hbar-track"><div class="hbar-fill ${HIGH_RISK_CLASSES.has(k) ? "" : "cyan"}" style="width:${Math.max(4, Math.round((v / maxV) * 100))}%;"></div></div>
            <div class="hbar-val">${v}</div>
          </div>
        `).join("");
      }

      // Top Services Chart
      const svcs = data.top_services || [];
      const svcBox = $("portfolioServicesChart");
      if (!svcs.length) svcBox.innerHTML = `<div class="empty">No services recorded.</div>`;
      else {
        const maxS = Math.max(1, ...svcs.map((x) => x.count));
        svcBox.innerHTML = svcs.map((x) => `
          <div class="hbar-row">
            <div class="hbar-label">${esc(x.service)}</div>
            <div class="hbar-track"><div class="hbar-fill amber" style="width:${Math.max(8, Math.round((x.count / maxS) * 100))}%;"></div></div>
            <div class="hbar-val">${x.count} asset${x.count === 1 ? "" : "s"}</div>
          </div>
        `).join("");
      }
    } catch {
      $("portfolioAssetsBody").innerHTML = `<tr><td colspan="9" class="empty">Failed to load portfolio summary.</td></tr>`;
    }
  }
  $("btnRefreshPortfolio").addEventListener("click", loadPortfolio);

  // --- History & Reports Audit Table ---
  function updateCompareCheckedBtn() {
    const n = state.checkedRuns.size;
    const btn = $("btnCompareChecked");
    btn.textContent = `⇄ Compare Selected (${n}/2)`;
    btn.disabled = n !== 2;
  }

  function renderHistoryTable() {
    const tbody = $("historyTableBody");
    const q = ($("historySearch").value || "").toLowerCase().trim();
    const list = state.runsList.filter((r) => {
      if (state.historyRiskFilter !== "ALL" && r.risk_level !== state.historyRiskFilter) return false;
      if (q && !`${r.target_url} ${r.target_domain} ${r.run_id}`.toLowerCase().includes(q)) return false;
      return true;
    });
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="10" class="empty">No matching assessments found.</td></tr>`;
      return;
    }
    tbody.innerHTML = list.map((r) => {
      const key = runKeyOf(r);
      const secrets = (r.js_secrets || 0) + (r.exposed_secrets || 0);
      const checked = state.checkedRuns.has(key);
      return `
        <tr>
          <td><input type="checkbox" class="chk" data-chk-run="${esc(key)}" ${checked ? "checked" : ""} /></td>
          <td>
            <div class="mono" style="color:#fff;font-weight:600;">${esc(r.target_url || r.target_domain || r.target_host || "local")}</div>
            <div style="display:flex;gap:5px;margin-top:3px;flex-wrap:wrap;">${modePillHtml(r.scan_mode)} ${gradePillHtml(r.passive_grade, r.passive_score)}</div>
          </td>
          <td class="mono-muted">${esc(r.run_id)}</td>
          <td class="mono-muted nowrap">${esc(r.timestamp)}</td>
          <td>${riskPillHtml(`${r.exposure_score ?? 0} ${r.risk_level || ""}`.trim())}</td>
          <td class="nowrap"><span class="badge ${r.tools_ok === r.tools_total ? "ok" : "warn"}">${r.tools_ok}/${r.tools_total}</span></td>
          <td class="mono" style="color:${secrets ? "#ff8fa3" : "var(--dim)"};font-weight:700;">${secrets}</td>
          <td class="mono">${r.classified_targets}</td>
          <td class="mono-muted">${r.graph_nodes}/${r.graph_edges}</td>
          <td>
            <div class="row-actions">
              <button class="btn-subtle xs" data-h-open="${esc(key)}">Open</button>
              <button class="btn-subtle xs" data-h-report="${esc(key)}">Report</button>
              <button class="btn-subtle xs" data-h-json="${esc(key)}">JSON</button>
            </div>
          </td>
        </tr>
      `;
    }).join("");

    tbody.querySelectorAll("[data-chk-run]").forEach((chk) => {
      chk.addEventListener("change", () => {
        const k = chk.dataset.chkRun;
        if (chk.checked) {
          if (state.checkedRuns.size >= 2) {
            const first = state.checkedRuns.values().next().value;
            state.checkedRuns.delete(first);
          }
          state.checkedRuns.add(k);
        } else {
          state.checkedRuns.delete(k);
        }
        updateCompareCheckedBtn();
        renderHistoryTable();
      });
    });
    tbody.querySelectorAll("[data-h-open]").forEach((b) => {
      b.addEventListener("click", async () => {
        state.selectedRunId = b.dataset.hOpen;
        switchView("results");
        await loadRunDetail(b.dataset.hOpen);
        switchSubTab("overview");
      });
    });
    tbody.querySelectorAll("[data-h-report]").forEach((b) => {
      b.addEventListener("click", async () => {
        const rep = await fetch(`/api/runs/${encodeURIComponent(b.dataset.hReport)}`).then((r) => r.json());
        exportExecutiveHtml(rep);
      });
    });
    tbody.querySelectorAll("[data-h-json]").forEach((b) => {
      b.addEventListener("click", async () => {
        const rep = await fetch(`/api/runs/${encodeURIComponent(b.dataset.hJson)}`).then((r) => r.json());
        downloadBlob(JSON.stringify(rep, null, 2), `${rep.run_id || "assessment"}.json`, "application/json");
      });
    });
  }

  $("historyRiskPills").querySelectorAll("[data-hrisk]").forEach((b) => {
    b.addEventListener("click", () => {
      state.historyRiskFilter = b.dataset.hrisk;
      $("historyRiskPills").querySelectorAll(".cat-pill").forEach((x) => x.classList.toggle("active", x === b));
      renderHistoryTable();
    });
  });
  $("historySearch").addEventListener("input", renderHistoryTable);
  $("btnRefreshHistory").addEventListener("click", loadRunsList);
  $("btnCompareChecked").addEventListener("click", () => {
    const pair = Array.from(state.checkedRuns);
    if (pair.length === 2) openCompareModal(pair[0], pair[1]);
  });
  $("btnExportHistoryCsv").addEventListener("click", () => {
    const header = ["RunID", "Target", "Date", "ExposureScore", "RiskLevel", "ToolsOK", "ToolsTotal", "Secrets", "Vectors", "GraphNodes", "GraphEdges"];
    const lines = [header.join(",")];
    state.runsList.forEach((r) => {
      lines.push([
        r.run_id, r.target_url || r.target_domain || r.target_host, r.timestamp,
        r.exposure_score, r.risk_level, r.tools_ok, r.tools_total,
        (r.js_secrets || 0) + (r.exposed_secrets || 0),
        r.classified_targets, r.graph_nodes, r.graph_edges,
      ].map(csvCell).join(","));
    });
    downloadBlob(lines.join("\n"), "CyBrain_Audit_History.csv", "text/csv");
  });

  // --- Composite Exposure Score ---
  function computeExposureScore(report) {
    const c = report.counts || {};
    const surf = report.attack_surface || {};
    const wat = surf.web_attack_targets || {};
    const services = surf.services || [];
    const notes = report.exposure_notes || [];

    const totalSecrets = (c.js_secrets || 0) + (c.exposed_secrets || 0);
    const secretPts = Math.min(30, totalSecrets * 7);

    let highClasses = 0;
    let totalClasses = 0;
    Object.entries(wat).forEach(([k, v]) => {
      const n = Array.isArray(v) ? v.length : (v && Array.isArray(v.candidates) ? v.candidates.length : 0);
      if (n > 0) {
        totalClasses++;
        if (HIGH_RISK_CLASSES.has(k)) highClasses++;
      }
    });
    const classPts = Math.min(30, highClasses * 6 + Math.max(0, totalClasses - highClasses) * 2);

    const hiddenTotal = (c.hidden_interesting_paths || 0) + (c.pii_sensitive_endpoints || 0);
    const hiddenPts = Math.min(15, hiddenTotal * 4);

    const dbPorts = new Set([21, 22, 23, 445, 1433, 1521, 3306, 3389, 5432, 6379, 27017]);
    const riskySvcs = services.filter((s) => dbPorts.has(Number(s.port))).length;
    const svcPts = Math.min(15, riskySvcs * 5 + Math.min(2, notes.length) * 2 + (services.length >= 4 ? 3 : 0));

    const paramPts = Math.min(10, (c.forms || 0) * 2 + Math.min(5, c.urls_with_params || 0));

    let score = Math.min(100, Math.round(secretPts + classPts + hiddenPts + svcPts + paramPts));
    const mode = inferReportMode(report);
    const rawHealth = report.passive_scan?.score ?? report.intel_brief?.target_info?.score;
    if (typeof rawHealth === "number") {
      const passiveRisk = Math.max(0, Math.min(100, Math.round(100 - rawHealth)));
      score = mode === "passive" ? Math.max(score, passiveRisk) : Math.min(100, Math.max(score, Math.round(score * 0.75 + passiveRisk * 0.25)));
    }
    let level = "Low", pillCls = "low", color = "#22c55e";
    if (score >= 70) { level = "Critical"; pillCls = "critical"; color = "#ff2a4d"; }
    else if (score >= 45) { level = "High"; pillCls = "high"; color = "#fb7185"; }
    else if (score >= 22) { level = "Medium"; pillCls = "medium"; color = "#f59e0b"; }

    return {
      score, level, pillCls, color,
      breakdown: `Secrets ${secretPts}/30 · Classes ${classPts}/30 · Paths ${hiddenPts}/15 · Services ${svcPts}/15 · Inputs ${paramPts}/10`,
    };
  }

  // --- Render Assessment Report ---
  function renderReport(report) {
    const c = report.counts || {};
    const art = report.artifact_status || {};
    const surf = report.attack_surface || {};
    const wat = surf.web_attack_targets || {};
    const graph = report.graph_seed || { nodes: [], edges: [] };
    const val = report.validation || {};

    $("resultsSubtitle").textContent = `${report.scope?.active_url || report.scope?.active_host || report.scope?.passive_domain || "Target"} · ${report.run_id}`;

    const rMode = inferReportMode(report);
    const smEl = $("scanModeBadge");
    if (smEl) {
      smEl.className = `mode-pill ${rMode}`;
      smEl.textContent = rMode === "passive" ? "PASSIVE ONLY" : rMode === "active" ? "ACTIVE ONLY" : "FULL PIPELINE";
    }
    const pGrade = report.passive_scan?.grade || report.intel_brief?.target_info?.grade || "";
    const pScore = report.passive_scan?.score ?? report.intel_brief?.target_info?.score;
    const pgEl = $("passiveGradeBadge");
    if (pgEl) {
      if (pGrade && pGrade !== "N/A") {
        pgEl.style.display = "inline-block";
        pgEl.className = `grade-pill ${gradeClass(pGrade)}`;
        pgEl.textContent = `Passive Grade ${pGrade}${typeof pScore === "number" ? ` · ${pScore}/100` : ""}`;
      } else {
        pgEl.style.display = "none";
      }
    }

    const vb = $("validationBadge");
    const overall = String(val.overall || "unknown");
    vb.className = "badge " + (overall === "success" || overall === "passed" ? "ok" : overall.includes("warn") ? "warn" : overall.includes("fail") || overall.includes("err") ? "red" : "");
    vb.textContent = overall.replace(/_/g, " ");
    const warnCount = (val.warnings || []).length;
    const errCount = (val.errors || []).length;
    $("validationNote").textContent = errCount ? `${errCount} error(s), ${warnCount} warning(s)` : warnCount ? `${warnCount} warning(s) · schema valid` : "All validation checks passed";

    if (!state.running) {
      const mapSt = (k) => (art[k] === "success" ? "done" : art[k] === "skipped" ? "skipped" : art[k] ? "failed" : "idle");
      const passiveSt = art.passive === "success"
        ? "done"
        : art.passive === "skipped"
          ? "skipped"
          : (report.passive_scan || report.intel_brief ? "done" : "skipped");
      const triage = report.llm_decisions?.post_triage;
      const triageSt = triage?.skipped ? (report.intel_brief ? "done" : "skipped") : (report.intel_brief || (triage && !triage.error) ? "done" : "idle");
      updateStepperEl("resultStepper", {
        passive: passiveSt,
        triage: triageSt, subfinder: mapSt("subfinder"), nmap: mapSt("nmap"),
        whatweb: mapSt("whatweb"), httpx: mapSt("httpx"), katana: mapSt("katana"),
        dirsearch: mapSt("dirsearch"), secretfinder: mapSt("secretfinder"),
        merge: errCount ? "failed" : "done",
      });
    }

    const risk = computeExposureScore(report);
    const circ = 2 * Math.PI * 46;
    const fillEl = $("riskGaugeFill");
    fillEl.style.stroke = risk.color;
    fillEl.style.strokeDashoffset = String(circ * (1 - risk.score / 100));
    $("riskScoreVal").textContent = risk.score;
    $("riskScoreVal").style.color = risk.color;
    $("riskLevelPill").className = `risk-pill ${risk.pillCls}`;
    $("riskLevelPill").textContent = risk.level;
    $("riskBreakdown").textContent = risk.breakdown;

    $("kpiServices").textContent = `${c.services ?? 0} / ${c.live_urls ?? 0}`;
    $("kpiServicesSub").textContent = `${c.subdomains ?? 0} subdomains (${c.sensitive_subdomains ?? 0} sensitive)`;
    $("kpiUrls").textContent = `${c.crawled_urls ?? 0} / ${c.forms ?? 0}`;
    $("kpiUrlsSub").textContent = `${c.urls_with_params ?? 0} parameterized (${c.unique_params ?? 0} params)`;
    $("kpiHidden").textContent = `${c.hidden_interesting_paths ?? 0} / ${c.pii_sensitive_endpoints ?? 0}`;
    $("kpiHiddenSub").textContent = "Hidden paths / PII endpoints";
    $("kpiSecrets").textContent = `${(c.js_secrets ?? 0) + (c.exposed_secrets ?? 0)}`;
    $("kpiSecretsSub").textContent = `${c.js_secrets ?? 0} JS + ${c.exposed_secrets ?? 0} Passive`;

    const totalTargets = Object.values(wat).reduce((acc, v) => acc + (Array.isArray(v) ? v.length : (v?.candidates?.length || 0)), 0);
    const nonEmptyClasses = Object.values(wat).filter((v) => (Array.isArray(v) ? v.length : (v?.candidates?.length || 0)) > 0).length;
    $("kpiTargets").textContent = totalTargets;
    $("kpiTargetsSub").textContent = `${nonEmptyClasses}/${Object.keys(wat).length || 12} active classes`;
    $("kpiGraph").textContent = `${(graph.nodes || []).length} / ${(graph.edges || []).length}`;
    $("kpiGraphSub").textContent = "Nodes / Edges (click to map)";

    renderOverview(report, wat, surf);
    renderPassivePosture(report);

    // Flatten findings
    const rows = [];
    const catCounts = { ALL: 0 };
    Object.entries(wat).forEach(([cat, val]) => {
      const items = Array.isArray(val) ? val : (val && Array.isArray(val.candidates) ? val.candidates : []);
      if (!items.length) return;
      catCounts[cat] = items.length;
      catCounts.ALL += items.length;
      items.forEach((it) => {
        if (typeof it === "string") rows.push({ cat, target: it, details: "" });
        else if (it && typeof it === "object") {
          const target = it.url || it.action || it.endpoint || it.path || it.source_url || it.token || it.value || JSON.stringify(it).slice(0, 90);
          const parts = [];
          if (it.method) parts.push(it.method);
          if (it.param || it.params) parts.push(`params: ${Array.isArray(it.params) ? it.params.join(", ") : (it.param || JSON.stringify(it.params))}`);
          if (it.status_code || it.status) parts.push(`HTTP ${it.status_code || it.status}`);
          if (it.type) parts.push(it.type);
          if (it.reason) parts.push(it.reason);
          rows.push({ cat, target: String(target), details: parts.join(" · ") });
        }
      });
    });
    state.surfaceRows = rows;
    state.selectedCategory = "ALL";
    state.showAllFindings = false;
    renderCategoryPills(catCounts);
    renderSurfaceTable();

    renderAIWorkbench(report);

    // Graph reset for new run
    state.graphRawNodes = graph.nodes || [];
    state.graphRawEdges = graph.edges || [];
    state.graphSelectedId = null;
    state.graphHoveredId = null;
    state.graphHiddenTypes.clear();
    state.graphShowAttackPath = false;
    $("btnHighlightPath").classList.remove("active");
    $("graphWorkspace").classList.remove("inspector-open");
    computeAttackPathHighlight(report);
    if ($("sub-graph").classList.contains("active")) buildAndDrawGraph(true);

    $("rawJsonPre").textContent = JSON.stringify(report, null, 2);
  }

  function extractPassiveDataView(report) {
    const ps = report.passive_scan;
    const ib = report.intel_brief;
    if (!ps && !ib) return null;

    if (ps && typeof ps === "object") {
      const tests = ps.tests || {};
      const findings = Array.isArray(ps.findings) ? ps.findings : [];
      return {
        available: true,
        raw: true,
        hasHtml: Boolean(ps.has_html_report ?? true),
        grade: ps.grade || ib?.target_info?.grade || "N/A",
        score: ps.score ?? ib?.target_info?.score ?? null,
        waf: Boolean(ps.waf ?? ib?.target_info?.waf),
        testsRun: ps.tests_run ?? 5,
        duration: ps.duration_seconds ?? ib?.target_info?.duration_seconds ?? 0,
        totalFindings: ps.total_findings ?? findings.length,
        coverageNote: ps.coverage_note || ib?.target_info?.coverage_note || "",
        tests,
        findings,
        defense: ib?.defense_profile || null,
        domains: ib?.discovered_domains?.all_target_domains || [],
      };
    }

    // Legacy run fallback from intel_brief
    const ti = ib.target_info || {};
    const dp = ib.defense_profile || {};
    const synthTests = {
      test_01_secrets: { status: "complete", findings: (ib.exposed_secrets || []).map((s) => ({ ...s, module: "test_01_secrets" })) },
      test_02_frontend_libs: { status: "complete", findings: (dp.vulnerable_libraries || []).map((l) => ({ ...l, module: "test_02_frontend_libs" })) },
      test_03_cookies: { status: "complete", findings: (dp.weak_cookies || []).map((c) => ({ ...c, module: "test_03_cookies" })) },
      test_05_security_headers: {
        status: "complete",
        findings: [
          ...(dp.csp?.allows_unsafe_inline ? [{ title: "CSP allows 'unsafe-inline'", severity: "high", module: "test_05_security_headers" }] : []),
          ...(dp.hsts?.configured === false ? [{ title: "HSTS header missing", severity: "medium", module: "test_05_security_headers" }] : []),
        ],
      },
      test_08_cors: { status: "complete", findings: (dp.cors_issues || []).map((c) => ({ ...c, module: "test_08_cors" })) },
    };
    const allF = Object.values(synthTests).flatMap((m) => m.findings || []);
    return {
      available: true,
      raw: false,
      hasHtml: false,
      grade: ti.grade || "N/A",
      score: ti.score ?? null,
      waf: Boolean(ti.waf),
      testsRun: ti.tests_run ?? 5,
      duration: ti.duration_seconds ?? 0,
      totalFindings: ti.total_findings ?? allF.length,
      coverageNote: ti.coverage_note || "Extracted from Level-1 Passive Intel Brief",
      tests: synthTests,
      findings: allF,
      defense: dp,
      domains: ib.discovered_domains?.all_target_domains || [],
    };
  }

  function renderPassiveHandoffBanner(report) {
    const box = $("passiveHandoffCard");
    if (!box) return;
    const pv = extractPassiveDataView(report);
    const tabBtn = $("subTabBtnPassive");
    if (!pv) {
      box.style.display = "none";
      if (tabBtn) tabBtn.textContent = "Passive Posture";
      return;
    }
    if (tabBtn) tabBtn.textContent = `Passive Posture (${pv.totalFindings})`;

    const rMode = inferReportMode(report);
    const ho = report.handoff_summary || {};
    const sansCount = ho.san_domains_fed ?? (report.intel_brief?.discovered_domains?.san_clean?.length || 0);
    const secCount = ho.passive_secrets_fed ?? (pv.tests.test_01_secrets?.findings?.length || 0);
    const libCount = ho.frontend_vuln_libs ?? (pv.tests.test_02_frontend_libs?.findings?.length || 0);
    const hdrCount = ho.header_cookie_cors_flaws ?? (
      (pv.tests.test_05_security_headers?.findings?.length || 0) +
      (pv.tests.test_03_cookies?.findings?.length || 0) +
      (pv.tests.test_08_cors?.findings?.length || 0)
    );
    const runKey = state.selectedRunId || report.run_id;

    box.style.display = "flex";
    box.innerHTML = `
      <div class="ho-top">
        <div class="ho-left">
          <div class="ho-grade-box">
            <span class="ho-grade-letter">${esc(pv.grade || "—")}</span>
            <span class="ho-grade-score">${pv.score !== null ? `${pv.score}/100` : "SCORE"}</span>
          </div>
          <div>
            <div class="ho-kicker">${rMode === "passive" ? "🛡️ 5-Module Passive Security Audit" : "🔗 Passive → Active Unified Intelligence Handoff"}</div>
            <div class="ho-title">${pv.testsRun}/5 Passive Modules · ${pv.totalFindings} Findings · WAF: ${pv.waf ? "Detected" : "None"}</div>
          </div>
        </div>
        <div class="ho-actions">
          ${pv.hasHtml ? `<a class="btn-subtle xs" style="text-decoration:none;" href="/api/runs/${encodeURIComponent(runKey)}/passive-html" target="_blank" rel="noopener">📄 Passive HTML Report ↗</a>` : ""}
          <button type="button" class="btn-accent xs" id="btnOpenPassiveTab">Explore 5-Module Audit →</button>
        </div>
      </div>
      <div class="ho-flow">
        <span class="ho-chip">🛡️ Passive JSON</span>
        <span class="ho-arrow">➔</span>
        <span class="ho-chip">🌐 ${sansCount} SAN Domains</span>
        <span class="ho-chip">🔑 ${secCount} Secrets</span>
        <span class="ho-chip">📦 ${libCount} JS Libs/CVEs</span>
        <span class="ho-chip">🍪 ${hdrCount} Header/Cookie/CORS</span>
        ${rMode === "full" ? `<span class="ho-arrow">➔</span><span class="ho-chip" style="border-color:var(--border-red);color:#ff8fa3;">⚡ Fed into Active Recon &amp; Attack Graph</span>` : ""}
      </div>
    `;
    $("btnOpenPassiveTab")?.addEventListener("click", () => switchSubTab("passive"));
  }

  function renderPassivePosture(report) {
    const host = $("passiveWorkspace");
    if (!host) return;
    const pv = extractPassiveDataView(report);
    if (!pv) {
      host.innerHTML = `<div class="empty">Passive scanner was skipped for this Active-Only assessment. Run a <strong>Passive Only</strong> or <strong>Passive → Active Pipeline</strong> scan to populate all 5 modules.</div>`;
      return;
    }

    const runKey = state.selectedRunId || report.run_id;
    const modKeys = Object.keys(PASSIVE_MOD_META);

    // Flatten findings with module linkage
    let allFindings = [];
    if (pv.findings.length && pv.findings.some((f) => f.module)) {
      allFindings = pv.findings;
    } else {
      modKeys.forEach((mk) => {
        ((pv.tests[mk] && pv.tests[mk].findings) || []).forEach((f) => {
          allFindings.push({ ...f, module: f.module || mk });
        });
      });
      if (!allFindings.length && pv.findings.length) allFindings = pv.findings;
    }

    const sevCounts = { ALL: allFindings.length, critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    allFindings.forEach((f) => {
      const sv = String(f.severity || "info").toLowerCase();
      if (sevCounts[sv] !== undefined) sevCounts[sv]++;
    });

    const q = state.passiveSearch.toLowerCase().trim();
    const filtered = allFindings.filter((f) => {
      if (state.passiveModFilter !== "ALL" && f.module !== state.passiveModFilter) return false;
      const sv = String(f.severity || "info").toLowerCase();
      if (state.passiveSevFilter !== "ALL" && sv !== state.passiveSevFilter) return false;
      if (q && !`${f.title || ""} ${f.location || ""} ${f.evidence || ""} ${f.cwe || ""}`.toLowerCase().includes(q)) return false;
      return true;
    });

    const dp = pv.defense || {};
    const cspTxt = dp.csp
      ? (dp.csp.allows_unsafe_inline || dp.csp.allows_unsafe_eval
          ? `Weakened (${[dp.csp.allows_unsafe_inline ? "unsafe-inline" : "", dp.csp.allows_unsafe_eval ? "unsafe-eval" : ""].filter(Boolean).join(", ")})`
          : "Hardened / No inline flaws")
      : "Inspected in Headers module";
    const hstsTxt = dp.hsts?.configured === true ? "Enabled" : dp.hsts?.configured === false ? "Missing" : "N/A";
    const srvTxt = [dp.server_header, dp.x_powered_by].filter(Boolean).join(" · ") || "Not disclosed";

    host.innerHTML = `
      <div class="ho-top" style="background:#0a090f;border:1px solid var(--border);border-radius:12px;padding:14px 16px;">
        <div class="ho-left">
          <div class="ho-grade-box">
            <span class="ho-grade-letter">${esc(pv.grade)}</span>
            <span class="ho-grade-score">${pv.score !== null ? `${pv.score}/100` : "SCORE"}</span>
          </div>
          <div>
            <div class="ho-kicker">🛡️ Semester-1 Passive Posture Engine</div>
            <div class="ho-title">${pv.testsRun}/5 Modules Completed · ${allFindings.length} Findings · ${pv.duration || 0}s</div>
            ${pv.coverageNote ? `<div class="mono-muted" style="margin-top:2px;">${esc(pv.coverageNote)}</div>` : ""}
          </div>
        </div>
        <div class="ho-actions">
          ${state.passiveModFilter !== "ALL" ? `<button type="button" class="btn-subtle xs" id="btnResetPMod">Show All 5 Modules</button>` : ""}
          ${pv.hasHtml ? `<a class="btn-accent xs" style="text-decoration:none;" href="/api/runs/${encodeURIComponent(runKey)}/passive-html" target="_blank" rel="noopener">📄 Open Full Passive HTML Report ↗</a>` : ""}
        </div>
      </div>

      <!-- 5 Interactive Module Cards -->
      <div class="pmod-grid">
        ${modKeys.map((mk) => {
          const meta = PASSIVE_MOD_META[mk];
          const tObj = pv.tests[mk] || {};
          const st = tObj.status || "not run";
          const mCount = Array.isArray(tObj.findings) ? tObj.findings.length : allFindings.filter((f) => f.module === mk).length;
          const isAct = state.passiveModFilter === mk;
          return `
            <div class="pmod-card ${isAct ? "active" : ""}" data-pmod="${mk}" title="Click to filter findings by ${esc(meta.title)}">
              <div class="pmod-top">
                <span class="pmod-icon">${meta.icon}</span>
                <span class="badge ${st === "complete" ? "ok" : "warn"}">${esc(st)}</span>
              </div>
              <div class="pmod-name">${esc(meta.title)}</div>
              <div class="pmod-meta">
                <span>${mCount} finding${mCount === 1 ? "" : "s"}</span>
                <span>${tObj.duration_seconds !== undefined ? `${tObj.duration_seconds}s` : ""}</span>
              </div>
            </div>
          `;
        }).join("")}
      </div>

      <!-- Defense Posture Matrix -->
      <div class="pdef-grid">
        <div class="pdef-box">
          <div class="pdef-lbl">Content-Security-Policy</div>
          <div class="pdef-val" style="color:${dp.csp?.xss_defense_weakened ? "#ff8fa3" : "#6ee7b7"};">${esc(cspTxt)}</div>
        </div>
        <div class="pdef-box">
          <div class="pdef-lbl">HSTS Transport Policy</div>
          <div class="pdef-val" style="color:${dp.hsts?.configured === false ? "#fcd34d" : "#e4e4e7"};">${esc(hstsTxt)}</div>
        </div>
        <div class="pdef-box">
          <div class="pdef-lbl">Disclosed Server / Stack</div>
          <div class="pdef-val">${esc(srvTxt)}</div>
        </div>
        <div class="pdef-box">
          <div class="pdef-lbl">WAF &amp; SAN Domains</div>
          <div class="pdef-val">WAF: ${pv.waf ? "Yes" : "No"} · SANs: ${pv.domains.length}</div>
        </div>
      </div>

      <!-- Filterable Passive Findings Explorer -->
      <div class="filter-bar" style="margin-bottom:4px;">
        <div class="pill-row" id="passiveSevPills">
          ${["ALL", "critical", "high", "medium", "low", "info"].map((sv) => `
            <button type="button" class="cat-pill ${state.passiveSevFilter === sv ? "active" : ""}" data-psev="${sv}">
              ${sv === "ALL" ? "All" : sv[0].toUpperCase() + sv.slice(1)} (${sevCounts[sv]})
            </button>
          `).join("")}
        </div>
        <input id="passiveSearchInput" class="clean-input" type="text" placeholder="Search passive findings, CWE, evidence..." value="${esc(state.passiveSearch)}" />
      </div>

      <div class="pfind-list">
        ${filtered.length ? filtered.slice(0, 120).map((f) => {
          const sv = String(f.severity || "info").toLowerCase();
          const mMeta = PASSIVE_MOD_META[f.module] || { short: f.module || "Passive" };
          return `
            <div class="pfind-card sev-${sv}">
              <div class="pfind-head">
                <div class="pfind-title">${esc(f.title || "Finding")}</div>
                <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
                  <span class="badge cyan">${esc(mMeta.short)}</span>
                  ${f.cwe ? `<span class="badge">${esc(f.cwe)}</span>` : ""}
                  ${riskPillHtml(sv)}
                </div>
              </div>
              ${f.location ? `<div class="mono-muted">📍 ${esc(f.location)}</div>` : ""}
              ${f.description ? `<div style="font-size:12px;color:var(--muted);">${esc(f.description)}</div>` : ""}
              ${f.evidence ? `<div class="pfind-ev">${esc(typeof f.evidence === "object" ? JSON.stringify(f.evidence, null, 2) : f.evidence)}</div>` : ""}
              ${f.remediation ? `<div class="pfind-rem"><strong>✓ Remediation:</strong> ${esc(f.remediation)}</div>` : ""}
            </div>
          `;
        }).join("") : `<div class="empty">No passive findings match the active filter.</div>`}
      </div>
    `;

    host.querySelectorAll("[data-pmod]").forEach((card) => {
      card.addEventListener("click", () => {
        const mk = card.dataset.pmod;
        state.passiveModFilter = state.passiveModFilter === mk ? "ALL" : mk;
        renderPassivePosture(report);
      });
    });
    $("btnResetPMod")?.addEventListener("click", () => {
      state.passiveModFilter = "ALL";
      renderPassivePosture(report);
    });
    host.querySelectorAll("[data-psev]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.passiveSevFilter = btn.dataset.psev;
        renderPassivePosture(report);
      });
    });
    $("passiveSearchInput")?.addEventListener("input", (e) => {
      state.passiveSearch = e.target.value;
      const pos = e.target.selectionStart;
      renderPassivePosture(report);
      const inp = $("passiveSearchInput");
      if (inp) { inp.focus(); inp.setSelectionRange(pos, pos); }
    });
  }

  function renderOverview(report, wat, surf) {
    renderPassiveHandoffBanner(report);
    const pr = report.llm_decisions?.post_recon || {};
    const heroBox = $("overviewHeroPath");
    if (pr && !pr.skipped && !pr.error && (pr.attack_path || pr.rationale || pr.web_attack_priorities?.length)) {
      const prios = Array.isArray(pr.web_attack_priorities) ? pr.web_attack_priorities.slice(0, 3) : [];
      heroBox.style.display = "block";
      heroBox.innerHTML = `
        <div class="hp-top">
          <div>
            <div class="hp-kicker">🎯 AI Priority Attack Vector (post_recon)</div>
            <div class="hp-url">${esc(pr.attack_path || report.scope?.active_url || "Primary target")}</div>
          </div>
          <button id="btnJumpAttackPath" class="btn-accent xs" type="button">Trace on Attack Graph →</button>
        </div>
        ${pr.rationale ? `<div class="hp-rationale">${esc(pr.rationale)}</div>` : ""}
        ${prios.length ? `
          <div class="hp-priorities">
            ${prios.map((p) => `
              <div class="hp-prio-item">
                <div class="hp-prio-head">
                  <span class="hp-prio-target">${esc(p.target || "")}</span>
                  ${riskPillHtml(p.vuln_class || "Target")}
                </div>
                <div class="hp-prio-why">${esc(p.why || "")}</div>
              </div>
            `).join("")}
          </div>
        ` : ""}
      `;
      $("btnJumpAttackPath")?.addEventListener("click", () => {
        switchSubTab("graph");
        state.graphShowAttackPath = true;
        $("btnHighlightPath").classList.add("active");
        setTimeout(() => buildAndDrawGraph(true), 60);
      });
    } else {
      heroBox.style.display = "none";
    }

    const chartBox = $("attackClassChart");
    const entries = Object.entries(wat)
      .map(([cat, v]) => ({ cat, label: CLASS_LABELS[cat] || cat, count: Array.isArray(v) ? v.length : (v?.candidates?.length || 0) }))
      .sort((a, b) => b.count - a.count);
    const nonZero = entries.filter((e) => e.count > 0);
    if (!nonZero.length) {
      chartBox.innerHTML = `<div class="empty">No classified web attack vectors in this assessment.</div>`;
    } else {
      const maxVal = Math.max(1, ...nonZero.map((e) => e.count));
      chartBox.innerHTML = nonZero.map((e) => `
        <div class="hbar-row clickable" data-jump-cat="${esc(e.cat)}" title="Filter Findings by ${esc(e.label)}">
          <div class="hbar-label">${esc(e.label)}</div>
          <div class="hbar-track"><div class="hbar-fill ${HIGH_RISK_CLASSES.has(e.cat) ? "" : "cyan"}" style="width:${Math.max(4, Math.round((e.count / maxVal) * 100))}%"></div></div>
          <div class="hbar-val">${e.count}</div>
        </div>
      `).join("");
      chartBox.querySelectorAll("[data-jump-cat]").forEach((row) => {
        row.addEventListener("click", () => {
          state.selectedCategory = row.dataset.jumpCat;
          switchSubTab("findings");
          document.querySelectorAll("#catPills .cat-pill").forEach((p) => p.classList.toggle("active", p.dataset.cat === state.selectedCategory));
          renderSurfaceTable();
        });
      });
    }

    const expBox = $("exposureBox");
    const countsMap = new Map();
    (report.exposure_notes || []).forEach((n) => {
      const k = String(n).trim();
      if (k) countsMap.set(k, (countsMap.get(k) || 0) + 1);
    });
    if (!countsMap.size) expBox.innerHTML = `<div class="empty">No critical exposure alerts flagged.</div>`;
    else {
      expBox.innerHTML = Array.from(countsMap.entries()).slice(0, 12).map(([txt, cnt]) => `
        <div class="exposure-item">
          <span>${esc(txt)}</span>
          ${cnt > 1 ? `<span class="exp-count">×${cnt}</span>` : ""}
        </div>
      `).join("");
    }

    const techs = surf.web_technologies || [];
    $("techChips").innerHTML = techs.length
      ? techs.map((t) => `<span class="dec-chip tech">${esc(typeof t === "string" ? t : `${t.name || t.tech || JSON.stringify(t)}${t.version ? ` ${t.version}` : ""}`)}</span>`).join("")
      : `<span class="dec-empty-note">No technologies fingerprinted for this assessment.</span>`;

    const svcs = surf.services || [];
    $("servicesList").innerHTML = !svcs.length
      ? `<div class="empty">No network services recorded (port scan skipped).</div>`
      : svcs.map((s) => {
        const exact = s.match_confidence === "version_exact";
        return `
          <div class="svc-card">
            <div class="svc-top">
              <span class="svc-port">:${esc(s.port)}/${esc(s.protocol || "tcp")}</span>
              <span class="badge ${exact ? "ok" : "warn"}">${exact ? "exact" : esc(s.match_confidence || "product")}</span>
            </div>
            <div class="svc-prod">${esc(s.product || s.service || "unknown")} ${esc(s.version || "")}</div>
            <div class="svc-meta">${esc(s.cve_lookup_key || s.service || "")}</div>
          </div>
        `;
      }).join("");
  }

  // --- Findings Table ---
  function renderCategoryPills(catCounts) {
    const wrap = $("catPills");
    wrap.innerHTML = "";
    Object.entries(catCounts).forEach(([cat, cnt]) => {
      const p = document.createElement("button");
      p.type = "button";
      p.dataset.cat = cat;
      p.className = "cat-pill" + (cat === state.selectedCategory ? " active" : "");
      p.textContent = `${cat === "ALL" ? "All" : (CLASS_LABELS[cat] || cat)} (${cnt})`;
      p.addEventListener("click", () => {
        state.selectedCategory = cat;
        state.showAllFindings = false;
        wrap.querySelectorAll(".cat-pill").forEach((x) => x.classList.toggle("active", x === p));
        renderSurfaceTable();
      });
      wrap.appendChild(p);
    });
  }
  function renderSurfaceTable() {
    const q = ($("surfaceSearch").value || "").toLowerCase().trim();
    const list = state.surfaceRows.filter((r) => {
      if (state.selectedCategory !== "ALL" && r.cat !== state.selectedCategory) return false;
      if (q && !`${r.cat} ${r.target} ${r.details}`.toLowerCase().includes(q)) return false;
      return true;
    });
    const shown = list.slice(0, state.showAllFindings ? list.length : 200);
    $("findingsCountLabel").textContent = list.length > shown.length ? `Showing ${shown.length} of ${list.length}` : `${list.length} target${list.length === 1 ? "" : "s"}`;
    const toggleBtn = $("btnToggleShowAll");
    toggleBtn.style.display = list.length > 200 ? "inline-block" : "none";
    toggleBtn.textContent = state.showAllFindings ? "Show First 200" : `Show All (${list.length})`;

    const tbody = $("surfaceTableBody");
    if (!shown.length) {
      tbody.innerHTML = `<tr><td colspan="4" class="empty">No matching findings.</td></tr>`;
      return;
    }
    tbody.innerHTML = shown.map((r, i) => `
      <tr>
        <td><span class="badge ${HIGH_RISK_CLASSES.has(r.cat) ? "red" : "cyan"}">${esc(CLASS_LABELS[r.cat] || r.cat)}</span></td>
        <td class="mono">${esc(r.target)}</td>
        <td class="mono-muted">${esc(r.details)}</td>
        <td><button type="button" class="btn-copy-cell" data-copy-idx="${i}">Copy</button></td>
      </tr>
    `).join("");
    tbody.querySelectorAll("[data-copy-idx]").forEach((b) => {
      b.addEventListener("click", () => {
        const row = shown[Number(b.dataset.copyIdx)];
        if (row) copyText(row.target, b);
      });
    });
  }
  $("surfaceSearch").addEventListener("input", renderSurfaceTable);
  $("btnToggleShowAll").addEventListener("click", () => { state.showAllFindings = !state.showAllFindings; renderSurfaceTable(); });
  $("btnExportFindingsCsv").addEventListener("click", () => {
    const lines = ["Category,Target,Details"];
    state.surfaceRows.forEach((r) => lines.push([CLASS_LABELS[r.cat] || r.cat, r.target, r.details].map(csvCell).join(",")));
    downloadBlob(lines.join("\n"), `CyBrain_Findings_${state.currentReport?.run_id || "run"}.csv`, "text/csv");
  });

  // =========================================================================
  // SECURITY ENGINEER AI ANALYSIS WORKBENCH
  // (Executive Verdict + Kill-Chain + Interactive Triage Queue + Stage Cards)
  // =========================================================================
  function triageStorageKey(runId) {
    return `vexora_triage_checks_${runId || "default"}`;
  }
  function loadTriageChecks(runId) {
    try {
      const raw = JSON.parse(localStorage.getItem(triageStorageKey(runId)) || "[]");
      return new Set(Array.isArray(raw) ? raw : []);
    } catch {
      return new Set();
    }
  }
  function saveTriageChecks(runId, setObj) {
    try {
      localStorage.setItem(triageStorageKey(runId), JSON.stringify(Array.from(setObj)));
    } catch {}
  }

  function normSev(raw) {
    const s = String(raw || "").toLowerCase();
    if (s.includes("crit") || s.includes("stripe") || s.includes("aws") || s.includes("private")) return "critical";
    if (s.includes("high") || s.includes("exposure") || s.includes("privilege") || s.includes("sqli") || s.includes("ssrf") || s.includes("lfi") || s.includes("cmd") || s.includes("ssti") || s.includes(".env") || s.includes("secret")) return "high";
    if (s.includes("med") || s.includes("idor") || s.includes("xss")) return "medium";
    return "low";
  }

  const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };

  function buildTriageQueue(report) {
    const dec = report.llm_decisions || {};
    const items = [];
    const seen = new Set();
    const push = (id, severity, source, target, why, nextStep) => {
      const key = `${source}|${target}`.toLowerCase();
      if (!target || seen.has(key)) return;
      seen.add(key);
      items.push({ id, severity, source, target: String(target), why: String(why || ""), nextStep: String(nextStep || "") });
    };

    const pr = dec.post_recon;
    if (pr && !pr.skipped && !pr.error && Array.isArray(pr.web_attack_priorities)) {
      pr.web_attack_priorities.forEach((p, idx) => {
        const tgt = p.target || pr.attack_path || "";
        const sev = normSev(`${p.vuln_class || ""} ${tgt}`);
        push(`pr_${idx}`, sev === "low" ? "high" : sev, "Final Path", tgt, p.why || pr.rationale || "", `Validate ${p.vuln_class || "exposure"} manually and verify access controls / input sanitization.`);
      });
    }

    const ps = dec.post_secretfinder;
    if (ps && !ps.skipped && !ps.error && Array.isArray(ps.exploitable_secrets)) {
      ps.exploitable_secrets.forEach((s, idx) => {
        const sev = normSev(s.type || "secret");
        push(`sf_${idx}`, sev === "low" ? "critical" : sev, "Secrets", s.type || "Exposed Credential", s.action || ps.auth_impact || "", "Rotate/revoke key immediately, remove from client JS bundle, and move secrets to server-side env vars.");
      });
    }

    const pd = dec.post_dirsearch;
    if (pd && !pd.skipped && !pd.error && Array.isArray(pd.critical_paths)) {
      pd.critical_paths.forEach((cp, idx) => {
        const sev = normSev(`${cp.risk || ""} ${cp.path || ""}`);
        push(`ds_${idx}`, sev, "Hidden Paths", cp.path || "", cp.risk || pd.summary || "", cp.next_check || "Restrict access or remove sensitive file from web root.");
      });
    }

    const pn = dec.post_nmap;
    if (pn && !pn.skipped && !pn.error && Array.isArray(pn.ranking)) {
      pn.ranking.forEach((r, idx) => {
        const sev = normSev(r.risk || "medium");
        push(`nm_${idx}`, sev, "Ports", `:${r.port} ${r.product || ""}`.trim(), r.why || "", "Verify service exposure against firewall rules and check vendor patch level.");
      });
    }

    const pk = dec.post_katana;
    if (pk && !pk.skipped && !pk.error) {
      [
        ["sqli_candidates", "high", "SQLi"],
        ["ssrf_lfi_candidates", "high", "SSRF / LFI"],
        ["idor_candidates", "medium", "IDOR"],
        ["xss_candidates", "medium", "XSS"],
      ].forEach(([k, sev, lbl]) => {
        if (Array.isArray(pk[k])) {
          pk[k].slice(0, 4).forEach((url, idx) => {
            push(`kt_${k}_${idx}`, sev, "Endpoints", url, `Flagged by AI as ${lbl} candidate from crawled parameters.`, `Verify ${lbl} protections (parameterized queries, allow-lists, authZ checks, or output encoding).`);
          });
        }
      });
    }

    items.sort((a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9));
    return items;
  }

  function renderChips(items, cls = "") {
    if (!Array.isArray(items) || !items.length) return `<span class="dec-empty-note">None</span>`;
    return `<div class="dec-chips">${items.map((i) => {
      const txt = typeof i === "object" ? JSON.stringify(i) : String(i);
      return `<span class="dec-chip ${cls} dec-chip-copy"><span>${esc(txt)}</span><button type="button" class="mini-copy-ico" data-copy-val="${esc(txt)}" title="Copy">⧉</button></span>`;
    }).join("")}</div>`;
  }

  function buildDecisionBody(stage, val) {
    if (!val || typeof val !== "object") return `<div class="dec-banner muted">${esc(String(val || "Empty response"))}</div>`;
    if (val.skipped) return `<div class="dec-banner muted"><strong>Skipped:</strong> ${esc(val.reason || "Stage was skipped.")}</div>`;
    if (val.error || val.parse_error) return `<div class="dec-banner danger"><strong>Error:</strong> ${esc(val.error || "Invalid JSON output from AI engine.")}</div>`;

    if (stage === "post_recon") {
      const prios = Array.isArray(val.web_attack_priorities) ? val.web_attack_priorities : [];
      return `
        ${val.attack_path ? `<div class="dec-hero-target"><div><div class="dec-section-label" style="margin-bottom:2px;color:#ff8fa3;">Primary Entry Point</div><div class="dec-hero-url">${esc(val.attack_path)}</div></div><div style="display:flex;gap:6px;align-items:center;"><button type="button" class="btn-copy-cell" data-copy-val="${esc(val.attack_path)}">Copy</button><span class="risk-pill high">Top Priority</span></div></div>` : ""}
        ${prios.length ? `<div><div class="dec-section-label">Prioritized Attack Vectors (${prios.length})</div><div class="dec-item-list">${prios.map((p, i) => {
          const sev = normSev(`${p.vuln_class || ""} ${p.target || ""}`);
          return `<div class="dec-item sev-${sev === "low" ? "high" : sev}"><div class="dec-item-top"><span class="dec-item-title"><span class="prio-rank">#${i + 1}</span>${esc(p.target || "")}</span><div style="display:flex;gap:5px;align-items:center;"><button type="button" class="mini-copy-ico" data-copy-val="${esc(p.target || "")}" title="Copy target">⧉</button>${riskPillHtml(p.vuln_class || "Target")}</div></div><div class="dec-item-desc">${esc(p.why || "")}</div></div>`;
        }).join("")}</div></div>` : ""}
        ${val.rationale ? `<div class="dec-banner"><strong>Analyst Rationale:</strong> ${esc(val.rationale)}</div>` : ""}
      `;
    }
    if (stage === "post_nmap") {
      const ranking = Array.isArray(val.ranking) ? val.ranking : [];
      return `
        ${val.top_target ? `<div class="dec-hero-target"><div><div class="dec-section-label" style="margin-bottom:2px;">Highest Risk Port</div><div class="dec-hero-url">Port ${esc(val.top_target)}</div></div><span class="risk-pill high">Priority</span></div>` : ""}
        ${ranking.length ? `<div class="dec-item-list">${ranking.map((r, i) => {
          const sev = normSev(r.risk || "medium");
          return `<div class="dec-item sev-${sev}"><div class="dec-item-top"><span class="dec-item-title"><span class="prio-rank">#${i + 1}</span><span class="dec-chip port" style="margin-right:6px;">:${esc(r.port)}</span>${esc(r.product || "unknown")}</span>${riskPillHtml(r.risk || "medium")}</div><div class="dec-item-desc">${esc(r.why || "")}</div></div>`;
        }).join("")}</div>` : `<div class="dec-empty-note">No ranked services returned.</div>`}
      `;
    }
    if (stage === "post_httpx") {
      return `
        <div><div class="dec-section-label">Priority Live Assets</div>${renderChips(val.priority_live_urls, "url")}</div>
        <div><div class="dec-section-label">Detected Stack</div>${renderChips(val.interesting_tech, "tech")}</div>
        ${val.reasoning ? `<div class="dec-banner"><strong>Reasoning:</strong> ${esc(val.reasoning)}</div>` : ""}
      `;
    }
    if (stage === "post_katana") {
      const groups = [
        { label: "IDOR Candidates", key: "idor_candidates", pill: "medium" },
        { label: "SQLi Candidates", key: "sqli_candidates", pill: "high" },
        { label: "XSS Candidates", key: "xss_candidates", pill: "medium" },
        { label: "SSRF / LFI Candidates", key: "ssrf_lfi_candidates", pill: "high" },
      ];
      return `
        <div class="dec-vec-grid">${groups.map((g) => {
          const arr = Array.isArray(val[g.key]) ? val[g.key] : [];
          return `<div class="dec-vec-box"><div class="dec-vec-head"><span class="dec-section-label" style="margin:0;">${esc(g.label)}</span><span class="risk-pill ${arr.length ? g.pill : "low"}">${arr.length}</span></div>${arr.length ? `<div class="dec-vec-list">${arr.map((u) => `<div class="dec-url-row"><div class="dec-vec-url">${esc(u)}</div><button type="button" class="mini-copy-ico" data-copy-val="${esc(u)}" title="Copy URL">⧉</button></div>`).join("")}</div>` : `<div class="dec-empty-note">None flagged</div>`}</div>`;
        }).join("")}</div>
        ${val.priority_rationale ? `<div class="dec-banner"><strong>Rationale:</strong> ${esc(val.priority_rationale)}</div>` : ""}
      `;
    }
    if (stage === "post_dirsearch") {
      const paths = Array.isArray(val.critical_paths) ? val.critical_paths : [];
      return `
        ${paths.length ? `<div class="dec-item-list">${paths.map((cp) => {
          const sev = normSev(`${cp.risk || ""} ${cp.path || ""}`);
          return `<div class="dec-item sev-${sev}"><div class="dec-item-top"><span class="dec-item-title">${esc(cp.path || "")}</span><div style="display:flex;gap:5px;align-items:center;"><button type="button" class="mini-copy-ico" data-copy-val="${esc(cp.path || "")}" title="Copy path">⧉</button>${riskPillHtml(cp.risk || "Risk")}</div></div>${cp.next_check ? `<div class="dec-item-action">→ <strong>Verify:</strong> ${esc(cp.next_check)}</div>` : ""}</div>`;
        }).join("")}</div>` : `<div class="dec-empty-note">No critical paths highlighted.</div>`}
        ${val.summary ? `<div class="dec-banner warn"><strong>Summary:</strong> ${esc(val.summary)}</div>` : ""}
      `;
    }
    if (stage === "post_secretfinder") {
      const secs = Array.isArray(val.exploitable_secrets) ? val.exploitable_secrets : [];
      return `
        ${secs.length ? `<div class="dec-item-list">${secs.map((s) => `<div class="dec-item sev-critical"><div class="dec-item-top"><span class="dec-item-title">${esc(s.type || "Secret")}</span><span class="risk-pill critical">Exposed</span></div><div class="dec-item-desc">${esc(s.action || "")}</div></div>`).join("")}</div>` : `<div class="dec-empty-note">No exploitable secrets flagged.</div>`}
        ${val.auth_impact ? `<div class="dec-banner danger"><strong>Auth Impact:</strong> ${esc(val.auth_impact)}</div>` : ""}
      `;
    }
    if (stage === "post_subfinder") {
      return `<div><div class="dec-section-label">Priority Subdomains</div>${renderChips(val.priority_targets, "url")}</div>${val.reasoning ? `<div class="dec-banner"><strong>Reasoning:</strong> ${esc(val.reasoning)}</div>` : ""}`;
    }
    if (stage === "post_triage") {
      return `
        ${val.priority_domains ? `<div><div class="dec-section-label">Priority Domains</div>${renderChips(val.priority_domains, "url")}</div>` : ""}
        ${val.immediate_focus ? `<div class="dec-banner warn"><strong>Immediate Focus:</strong> ${esc(val.immediate_focus)}</div>` : ""}
        ${val.subfinder_strategy ? `<div class="dec-item"><div class="dec-section-label">Subfinder Strategy</div><div class="dec-item-desc">${esc(val.subfinder_strategy)}</div></div>` : ""}
        ${val.secrets_action_plan ? `<div class="dec-item sev-critical"><div class="dec-section-label">Secrets Action Plan</div><div class="dec-item-desc">${esc(val.secrets_action_plan)}</div></div>` : ""}
        ${val.web_attack_entry_points ? `<div class="dec-item sev-high"><div class="dec-section-label">Web Entry Points</div><div class="dec-item-desc">${esc(val.web_attack_entry_points)}</div></div>` : ""}
      `;
    }
    return Object.entries(val).map(([k, v]) => `<div class="dec-item"><div class="dec-section-label">${esc(k)}</div><div class="dec-item-desc">${Array.isArray(v) ? renderChips(v) : esc(typeof v === "object" ? JSON.stringify(v) : String(v))}</div></div>`).join("");
  }

  function renderAIWorkbench(report) {
    const host = $("aiWorkbench");
    if (!host) return;
    const dec = (report && report.llm_decisions) || {};
    const entries = Object.entries(dec);
    if (!entries.length) {
      host.innerHTML = `<div class="empty">No AI analysis recorded for this assessment.</div>`;
      return;
    }

    const activeEntries = entries.filter(([, v]) => v && !v.skipped);
    const skippedCount = entries.length - activeEntries.length;
    const errCount = activeEntries.filter(([, v]) => v.error || v.parse_error).length;
    const runId = report.run_id || state.selectedRunId || "run";
    const queue = buildTriageQueue(report);
    const checked = loadTriageChecks(runId);
    const triagedCount = queue.filter((i) => checked.has(i.id)).length;
    const triagePct = queue.length ? Math.round((triagedCount / queue.length) * 100) : 0;

    // Synthesize 4-Step Kill Chain from real decisions
    const pr = dec.post_recon && !dec.post_recon.skipped && !dec.post_recon.error ? dec.post_recon : {};
    const ph = dec.post_httpx && !dec.post_httpx.skipped && !dec.post_httpx.error ? dec.post_httpx : {};
    const pn = dec.post_nmap && !dec.post_nmap.skipped && !dec.post_nmap.error ? dec.post_nmap : {};
    const pd = dec.post_dirsearch && !dec.post_dirsearch.skipped && !dec.post_dirsearch.error ? dec.post_dirsearch : {};
    const ps = dec.post_secretfinder && !dec.post_secretfinder.skipped && !dec.post_secretfinder.error ? dec.post_secretfinder : {};
    const pt = dec.post_triage && !dec.post_triage.skipped && !dec.post_triage.error ? dec.post_triage : {};

    const kcEntry = (ph.priority_live_urls && ph.priority_live_urls[0]) || report.scope?.active_url || report.scope?.active_host || "N/A";
    const kcEntrySub = Array.isArray(ph.interesting_tech) && ph.interesting_tech.length ? ph.interesting_tech.slice(0, 2).join(" · ") : `${report.counts?.live_urls ?? 0} live asset(s)`;
    const kcVector = pr.attack_path || (pr.web_attack_priorities?.[0]?.target) || kcEntry;
    const kcVectorSub = pr.web_attack_priorities?.[0]?.vuln_class ? `Top class: ${pr.web_attack_priorities[0].vuln_class}` : "Primary AI entry point";
    const kcSurface = [
      pn.top_target ? `Port :${pn.top_target}` : null,
      pd.critical_paths?.[0]?.path || null,
    ].filter(Boolean).join(" + ") || `${report.counts?.services ?? 0} service(s) / ${report.counts?.hidden_interesting_paths ?? 0} path(s)`;
    const kcSurfaceSub = pd.critical_paths?.[0]?.risk || (pn.ranking?.[0]?.product ? `Service: ${pn.ranking[0].product}` : "Network & hidden paths");
    const secList = Array.isArray(ps.exploitable_secrets) ? ps.exploitable_secrets : [];
    const kcImpact = secList.length ? `${secList.length} Exposed Secret${secList.length === 1 ? "" : "s"}` : (pt.immediate_focus ? "Immediate Review" : "Surface Risk");
    const kcImpactSub = secList.length
      ? Array.from(new Set(secList.map((s) => s.type).filter(Boolean))).slice(0, 2).join(", ")
      : (ps.auth_impact || pt.immediate_focus || "No critical keys flagged").slice(0, 68);

    // Filter triage queue
    const sevCounts = { ALL: queue.length, critical: 0, high: 0, medium: 0, low: 0 };
    queue.forEach((it) => { if (sevCounts[it.severity] !== undefined) sevCounts[it.severity]++; });
    const filteredQ = queue.filter((it) => {
      if (state.aiSevFilter !== "ALL" && it.severity !== state.aiSevFilter) return false;
      if (state.aiHideTriaged && checked.has(it.id)) return false;
      return true;
    });
    const shownQ = state.aiShowAllQueue ? filteredQ : filteredQ.slice(0, 8);

    // Filter stage cards
    const orderedStages = [...entries]
      .filter(([stage, v]) => {
        if (!state.aiShowSkipped && v && v.skipped) return false;
        if (state.aiStageFilter !== "ALL" && stage !== state.aiStageFilter) return false;
        return true;
      })
      .sort(([a], [b]) => (a === "post_recon" ? -1 : b === "post_recon" ? 1 : 0));

    host.innerHTML = `
      <!-- 1. Executive Verdict & Kill-Chain Flow -->
      <div class="ai-verdict-card">
        <div class="ai-verdict-top">
          <div>
            <div class="ai-verdict-kicker">🧠 AI Security Engineer Briefing</div>
            <div class="ai-verdict-title">${esc(report.scope?.active_url || report.scope?.active_host || runId)}</div>
            <div class="ai-verdict-meta">
              <span class="badge ok">${activeEntries.length - errCount}/${activeEntries.length} stages analyzed</span>
              <span class="badge cyan">${queue.length} prioritized actions</span>
              ${sevCounts.critical ? `<span class="badge red">${sevCounts.critical} critical</span>` : ""}
              ${errCount ? `<span class="badge warn">${errCount} stage error(s)</span>` : ""}
            </div>
          </div>
          <div class="ai-verdict-actions">
            <button type="button" class="btn-subtle xs" id="btnCopyPlaybook">📋 Copy Triage Playbook</button>
            <button type="button" class="btn-accent xs" id="btnAiTraceGraph">🎯 Trace on Attack Graph</button>
          </div>
        </div>

        <div class="kill-chain">
          <div class="kc-step">
            <div class="kc-step-head"><span>Entry Surface</span><span class="kc-step-num">1</span></div>
            <div class="kc-step-val">${esc(kcEntry)}</div>
            <div class="kc-step-sub">${esc(kcEntrySub)}</div>
          </div>
          <div class="kc-step s-vector">
            <div class="kc-step-head"><span>Primary Vector</span><span class="kc-step-num">2</span></div>
            <div class="kc-step-val">${esc(kcVector)}</div>
            <div class="kc-step-sub">${esc(kcVectorSub)}</div>
          </div>
          <div class="kc-step s-surface">
            <div class="kc-step-head"><span>Services &amp; Paths</span><span class="kc-step-num">3</span></div>
            <div class="kc-step-val">${esc(kcSurface)}</div>
            <div class="kc-step-sub">${esc(kcSurfaceSub)}</div>
          </div>
          <div class="kc-step s-impact">
            <div class="kc-step-head"><span>Credential / Impact</span><span class="kc-step-num">4</span></div>
            <div class="kc-step-val">${esc(kcImpact)}</div>
            <div class="kc-step-sub">${esc(kcImpactSub)}</div>
          </div>
        </div>
      </div>

      <!-- 2. Unified Interactive Triage Queue -->
      <div class="ai-triage-card">
        <div class="ai-triage-head">
          <div class="ai-triage-title">
            <strong>Actionable Triage Queue</strong>
            <span class="mono-muted">Prioritized checklist saved per assessment</span>
          </div>
          <div class="triage-progress">
            <span>${triagedCount}/${queue.length} triaged</span>
            <div class="triage-bar"><div class="triage-bar-fill" style="width:${triagePct}%"></div></div>
          </div>
        </div>

        <div class="triage-toolbar">
          <div class="pill-row" id="aiSevPills">
            ${["ALL", "critical", "high", "medium", "low"].map((s) => `
              <button type="button" class="cat-pill ${state.aiSevFilter === s ? "active" : ""}" data-aisev="${s}">
                ${s === "ALL" ? "All" : s[0].toUpperCase() + s.slice(1)} (${sevCounts[s]})
              </button>
            `).join("")}
          </div>
          <div class="log-actions">
            <label class="auto-scroll-lbl"><input type="checkbox" id="chkHideTriaged" ${state.aiHideTriaged ? "checked" : ""} /> Hide triaged</label>
          </div>
        </div>

        <div class="triage-list">
          ${shownQ.length ? shownQ.map((it) => {
            const isDone = checked.has(it.id);
            return `
              <div class="triage-item sev-${it.severity} ${isDone ? "checked" : ""}">
                <input type="checkbox" class="triage-chk" data-ti-chk="${esc(it.id)}" ${isDone ? "checked" : ""} />
                <div class="ti-body">
                  <div class="ti-top">
                    <div class="ti-title-row">
                      <span class="ti-target">${esc(it.target)}</span>
                      <button type="button" class="mini-copy-ico" data-copy-val="${esc(it.target)}" title="Copy target">⧉</button>
                    </div>
                    <div class="ti-tags">
                      <span class="badge">${esc(it.source)}</span>
                      ${riskPillHtml(it.severity)}
                    </div>
                  </div>
                  ${it.why ? `<div class="ti-why">${esc(it.why)}</div>` : ""}
                  ${it.nextStep ? `<div class="ti-next"><strong>→ Action:</strong> ${esc(it.nextStep)}</div>` : ""}
                </div>
              </div>
            `;
          }).join("") : `<div class="empty">No matching triage items.</div>`}
        </div>

        ${filteredQ.length > 8 ? `
          <div style="text-align:center;">
            <button type="button" class="btn-subtle xs" id="btnToggleAllQueue">
              ${state.aiShowAllQueue ? "Show Top 8" : `Show All ${filteredQ.length} Actions`}
            </button>
          </div>
        ` : ""}
      </div>

      <!-- 3. Stage-by-Stage AI Deep-Dive -->
      <div class="ai-stage-nav">
        <div class="pill-row" id="aiStagePills">
          <button type="button" class="cat-pill ${state.aiStageFilter === "ALL" ? "active" : ""}" data-aistage="ALL">All Stages</button>
          ${activeEntries.map(([st]) => {
            const m = DECISION_META[st] || { icon: "🧠", title: st };
            const shortLbl = st.replace(/^post_/, "");
            return `<button type="button" class="cat-pill ${state.aiStageFilter === st ? "active" : ""}" data-aistage="${esc(st)}">${m.icon} ${esc(shortLbl)}</button>`;
          }).join("")}
        </div>
        ${skippedCount > 0 ? `<label class="auto-scroll-lbl"><input type="checkbox" id="chkShowSkipped" ${state.aiShowSkipped ? "checked" : ""} /> Show skipped (${skippedCount})</label>` : ""}
      </div>

      <div class="decisions-grid" id="decisionsGrid">
        ${orderedStages.map(([stage, val], idx) => {
          const meta = DECISION_META[stage] || { icon: "🧠", title: stage, sub: stage };
          const hasErr = val && (val.error || val.parse_error);
          const isSkipped = val && val.skipped;
          const badgeCls = hasErr ? "warn" : isSkipped ? "" : "ok";
          const badgeTxt = hasErr ? "ERROR" : isSkipped ? "SKIPPED" : "OK";
          const extraCls = stage === "post_recon" ? "full-width card-hero" : isSkipped ? "card-skipped" : hasErr ? "card-error" : (stage === "post_katana" ? "full-width" : "");
          return `
            <div class="dec-card ${extraCls}">
              <div class="dec-head">
                <div class="dec-title-wrap">
                  <div class="dec-icon">${meta.icon}</div>
                  <div><div class="dec-stage">${esc(meta.title)}</div><div class="dec-sub">${esc(meta.sub)}</div></div>
                </div>
                <div class="dec-actions">
                  <button type="button" class="btn-json-toggle" data-json-idx="${idx}">{ } JSON</button>
                  <span class="badge ${badgeCls}">${badgeTxt}</span>
                </div>
              </div>
              <div class="dec-content" id="decVisual-${idx}">${buildDecisionBody(stage, val)}</div>
              <pre class="dec-raw-json" id="decRaw-${idx}">${esc(JSON.stringify(val, null, 2))}</pre>
            </div>
          `;
        }).join("")}
      </div>
    `;

    // Wire actions
    $("btnCopyPlaybook")?.addEventListener("click", () => {
      const lines = [
        `# CyBrain AI Triage Playbook — ${report.scope?.active_url || runId}`,
        `Run ID: ${runId} | Exposure Actions: ${queue.length}`,
        "",
        "## Priority Kill-Chain",
        `1. Entry Surface: ${kcEntry}`,
        `2. Primary Vector: ${kcVector}`,
        `3. Services & Paths: ${kcSurface}`,
        `4. Impact: ${kcImpact}`,
        "",
        "## Action Checklist",
        ...queue.map((i) => `- [${checked.has(i.id) ? "x" : " "}] **[${i.severity.toUpperCase()}]** (${i.source}) \`${i.target}\`\n  - Why: ${i.why}\n  - Action: ${i.nextStep}`),
      ];
      copyText(lines.join("\n"), $("btnCopyPlaybook"));
    });

    $("btnAiTraceGraph")?.addEventListener("click", () => {
      switchSubTab("graph");
      state.graphShowAttackPath = true;
      $("btnHighlightPath").classList.add("active");
      setTimeout(() => buildAndDrawGraph(true), 60);
    });

    host.querySelectorAll("[data-aisev]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.aiSevFilter = btn.dataset.aisev;
        state.aiShowAllQueue = false;
        renderAIWorkbench(report);
      });
    });

    $("chkHideTriaged")?.addEventListener("change", (e) => {
      state.aiHideTriaged = e.target.checked;
      renderAIWorkbench(report);
    });

    $("btnToggleAllQueue")?.addEventListener("click", () => {
      state.aiShowAllQueue = !state.aiShowAllQueue;
      renderAIWorkbench(report);
    });

    host.querySelectorAll("[data-ti-chk]").forEach((chk) => {
      chk.addEventListener("change", () => {
        const id = chk.dataset.tiChk;
        if (chk.checked) checked.add(id);
        else checked.delete(id);
        saveTriageChecks(runId, checked);
        renderAIWorkbench(report);
      });
    });

    host.querySelectorAll("[data-aistage]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.aiStageFilter = btn.dataset.aistage;
        renderAIWorkbench(report);
      });
    });

    $("chkShowSkipped")?.addEventListener("change", (e) => {
      state.aiShowSkipped = e.target.checked;
      renderAIWorkbench(report);
    });

    host.querySelectorAll("[data-copy-val]").forEach((btn) => {
      btn.addEventListener("click", () => copyText(btn.dataset.copyVal, btn));
    });

    host.querySelectorAll(".btn-json-toggle").forEach((btn) => {
      btn.addEventListener("click", () => {
        const idx = btn.dataset.jsonIdx;
        const raw = $(`decRaw-${idx}`);
        const vis = $(`decVisual-${idx}`);
        const open = raw.classList.toggle("open");
        vis.style.display = open ? "none" : "flex";
        btn.classList.toggle("active", open);
        btn.textContent = open ? "Card View" : "{ } JSON";
      });
    });
  }

  // =========================================================================
  // REDESIGNED ZERO-OVERLAP ENTERPRISE ATTACK FLOW GRAPH
  // (5-Column Swimlane Pills + Smooth Bézier Curves + Focus View + Spotlight)
  // =========================================================================
  function cleanUrlShort(raw) {
    return String(raw || "").replace(/^https?:\/\//i, "").replace(/\/$/, "");
  }

  function formatNodeTitle(label, n) {
    const p = (n && n.props) || {};
    if (label === "Host") return p.address || n.id;
    if (label === "Service") return `:${p.port || "?"} ${p.product || p.service || ""}`.trim();
    if (label === "WebApp") return cleanUrlShort(p.url || n.id);
    if (label === "LiveURL") return `${cleanUrlShort(p.url || n.id)}${p.status_code ? ` [${p.status_code}]` : ""}`;
    if (label === "Technology") return `${p.name || n.id}${p.version ? ` ${p.version}` : ""}`.trim();
    if (label === "HiddenPath") return `${p.path || cleanUrlShort(p.url || n.id)}${p.status ? ` [${p.status}]` : ""}`;
    if (label === "Endpoint") {
      const path = String(p.url || n.id).replace(/^https?:\/\/[^/]+/, "") || "/";
      return `${p.method ? `${p.method} ` : ""}${path}`;
    }
    if (label === "Parameter") {
      const cls = Array.isArray(p.attack_classes) && p.attack_classes.length ? ` [${p.attack_classes[0]}]` : "";
      return `${p.name || n.id}${cls}`;
    }
    if (label === "Secret") return p.title || p.type || "Secret";
    if (label === "DefenseFlaw") return p.name || p.title || p.detail || "Defense Flaw";
    return n.name || p.name || p.title || cleanUrlShort(p.url) || n.id || label;
  }

  function truncateFit(ctx, text, maxW) {
    const s = String(text || "");
    if (ctx.measureText(s).width <= maxW) return s;
    let lo = 0, hi = s.length;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (ctx.measureText(s.slice(0, mid) + "…").width <= maxW) lo = mid;
      else hi = mid - 1;
    }
    return s.slice(0, Math.max(1, lo)) + "…";
  }

  function selectGraphSubset() {
    const raw = state.graphRawNodes;
    if (state.graphDensity === "full") {
      return [...raw]
        .sort((a, b) => (TYPE_PRIORITY[a.label || a.type] ?? 9) - (TYPE_PRIORITY[b.label || b.type] ?? 9))
        .slice(0, 200);
    }

    // Focus View: High-signal entities only — compact & crisp!
    const keepAlways = new Set(["Host", "Domain", "Subdomain", "Service", "Port", "WebApp", "LiveURL", "Secret", "DefenseFlaw", "Finding"]);
    const selected = [];
    const selectedIds = new Set();
    const techs = [];
    const hiddenPaths = [];
    const params = [];
    const endpoints = [];

    raw.forEach((n) => {
      const l = n.label || n.type || "Node";
      if (keepAlways.has(l)) {
        selected.push(n);
        selectedIds.add(n.id);
      } else if (l === "Technology") techs.push(n);
      else if (l === "HiddenPath") hiddenPaths.push(n);
      else if (l === "Parameter") params.push(n);
      else if (l === "Endpoint" || l === "Form" || l === "URL") endpoints.push(n);
    });

    techs.slice(0, 6).forEach((n) => { selected.push(n); selectedIds.add(n.id); });

    // Prioritize sensitive HiddenPaths (status 200 + keywords)
    const sensitiveRe = /\.(env|git|bak|sql|zip|config|conf|ini|log)|config|admin|secret|backup|token|swagger|openapi|debug|actuator|phpinfo|graphql|api/i;
    hiddenPaths.sort((a, b) => {
      const sa = (Number(a.props?.status) === 200 ? 10 : 0) + (sensitiveRe.test(String(a.props?.path || "")) ? 8 : 0);
      const sb = (Number(b.props?.status) === 200 ? 10 : 0) + (sensitiveRe.test(String(b.props?.path || "")) ? 8 : 0);
      return sb - sa;
    });
    hiddenPaths.slice(0, 7).forEach((n) => { selected.push(n); selectedIds.add(n.id); });

    // Prioritize Parameters with classified attack_classes
    params.sort((a, b) => ((b.props?.attack_classes?.length || 0) - (a.props?.attack_classes?.length || 0)));
    const keptParamIds = new Set();
    params.slice(0, 7).forEach((n) => { selected.push(n); selectedIds.add(n.id); keptParamIds.add(n.id); });

    // Keep up to 6 Endpoints directly connected to those kept parameters
    const connectedEndpointIds = new Set();
    state.graphRawEdges.forEach((e) => {
      const a = e.src || e.source || e.from;
      const b = e.dst || e.target || e.to;
      if (keptParamIds.has(b)) connectedEndpointIds.add(a);
      if (keptParamIds.has(a)) connectedEndpointIds.add(b);
    });
    endpoints
      .filter((n) => connectedEndpointIds.has(n.id))
      .slice(0, 6)
      .forEach((n) => {
        if (!selectedIds.has(n.id)) {
          selected.push(n);
          selectedIds.add(n.id);
        }
      });

    // If still very few endpoints and no secrets/paths, include up to 6 endpoints
    if (selected.length < 10 && endpoints.length) {
      endpoints.slice(0, 6).forEach((n) => {
        if (!selectedIds.has(n.id)) {
          selected.push(n);
          selectedIds.add(n.id);
        }
      });
    }
    return selected;
  }

  function computeAttackPathHighlight(report) {
    state.graphAttackPathNodes = new Set();
    state.graphAttackPathEdges = new Set();
    const rawNodes = state.graphRawNodes;
    const rawEdges = state.graphRawEdges;
    if (!rawNodes.length) return;

    const needles = [];
    const pr = report.llm_decisions?.post_recon || {};
    if (pr.attack_path) needles.push(String(pr.attack_path).toLowerCase());
    if (Array.isArray(pr.web_attack_priorities)) {
      pr.web_attack_priorities.forEach((p) => { if (p?.target) needles.push(String(p.target).toLowerCase()); });
    }
    const pn = report.llm_decisions?.post_nmap || {};
    if (pn.top_target) needles.push(`:${pn.top_target}/`);

    const adj = new Map();
    const idSet = new Set(rawNodes.map((n) => n.id));
    rawEdges.forEach((e) => {
      const a = e.src || e.source || e.from;
      const b = e.dst || e.target || e.to;
      if (!idSet.has(a) || !idSet.has(b)) return;
      if (!adj.has(a)) adj.set(a, []);
      if (!adj.has(b)) adj.set(b, []);
      const ek = `${a}->${b}`;
      adj.get(a).push({ n: b, ek });
      adj.get(b).push({ n: a, ek });
    });

    const host = rawNodes.find((n) => (n.label || n.type) === "Host") || rawNodes[0];
    const matchedTargets = new Set();
    rawNodes.forEach((n) => {
      const label = n.label || n.type || "Node";
      const text = `${n.id} ${JSON.stringify(n.props || {})}`.toLowerCase();
      if (label === "Secret" || label === "DefenseFlaw") matchedTargets.add(n.id);
      if (label === "HiddenPath" && /\.(env|git|sql|bak)|config\.json|admin/i.test(String(n.props?.path || ""))) matchedTargets.add(n.id);
      if (needles.some((nd) => nd.length >= 2 && text.includes(nd))) matchedTargets.add(n.id);
    });

    matchedTargets.forEach((targetId) => {
      if (targetId === host.id) { state.graphAttackPathNodes.add(host.id); return; }
      const prev = new Map([[targetId, null]]);
      const q = [targetId];
      let found = false;
      while (q.length) {
        const cur = q.shift();
        if (cur === host.id) { found = true; break; }
        for (const step of (adj.get(cur) || [])) {
          if (!prev.has(step.n)) {
            prev.set(step.n, { from: cur, ek: step.ek });
            q.push(step.n);
          }
        }
      }
      if (found) {
        let cur = host.id;
        state.graphAttackPathNodes.add(cur);
        while (prev.get(cur)) {
          const p = prev.get(cur);
          state.graphAttackPathEdges.add(p.ek);
          state.graphAttackPathNodes.add(p.from);
          cur = p.from;
        }
      }
    });
  }

  function fitGraphToView() {
    const b = state.graphBounds;
    const bw = Math.max(120, b.maxX - b.minX);
    const bh = Math.max(120, b.maxY - b.minY);
    const padX = 28;
    const padY = 26;
    const zx = (state.graphCanvasW - padX * 2) / bw;
    const zy = (state.graphCanvasH - padY * 2) / bh;
    state.graphZoom = Math.max(0.62, Math.min(1.25, Math.min(zx, zy)));
    const midX = (b.minX + b.maxX) / 2;
    const midY = (b.minY + b.maxY) / 2;
    state.graphPanX = state.graphCanvasW / 2 - midX * state.graphZoom;
    state.graphPanY = state.graphCanvasH / 2 - midY * state.graphZoom;
  }

  function buildAndDrawGraph(resetCamera = false) {
    const canvas = $("graphCanvas");
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    const W = Math.max(rect.width || 800, 480);
    const H = 560;
    state.graphCanvasW = W;
    state.graphCanvasH = H;
    canvas.width = W * dpr;
    canvas.height = H * dpr;

    const subset = selectGraphSubset();

    // Legend counts from subset
    const allTypeCounts = {};
    subset.forEach((n) => {
      const l = n.label || n.type || "Node";
      allTypeCounts[l] = (allTypeCounts[l] || 0) + 1;
    });

    const visibleRaw = subset.filter((n) => !state.graphHiddenTypes.has(n.label || n.type || "Node"));
    const visIdSet = new Set(visibleRaw.map((n, i) => n.id || String(i)));

    const validEdges = [];
    const rawAdj = new Map();
    state.graphRawEdges.forEach((e) => {
      const a = e.src || e.source || e.from;
      const b = e.dst || e.target || e.to;
      if (visIdSet.has(a) && visIdSet.has(b)) {
        validEdges.push({ src: a, dst: b, type: e.type || "" });
        if (!rawAdj.has(a)) rawAdj.set(a, []);
        if (!rawAdj.has(b)) rawAdj.set(b, []);
        rawAdj.get(a).push(b);
        rawAdj.get(b).push(a);
      }
    });

    const nodesPos = [];
    const nodeMap = new Map();
    const lanesMeta = [];

    if (visibleRaw.length) {
      if (state.graphLayout === "flow") {
        // 5-Column Left-to-Right Swimlane Layout — ZERO OVERLAPS!
        const activeLanes = FLOW_LANES.map((lane) => {
          const items = visibleRaw
            .filter((n) => lane.types.has(n.label || n.type || "Node"))
            .sort((a, b) => {
              const pa = TYPE_PRIORITY[a.label || a.type] ?? 9;
              const pb = TYPE_PRIORITY[b.label || b.type] ?? 9;
              if (pa !== pb) return pa - pb;
              return formatNodeTitle(a.label, a).localeCompare(formatNodeTitle(b.label, b));
            });
          return { ...lane, items };
        }).filter((l) => l.items.length > 0);

        // Any node not matching predefined lanes goes to last lane
        const matchedSet = new Set(activeLanes.flatMap((l) => l.items.map((n) => n.id)));
        const orphans = visibleRaw.filter((n) => !matchedSet.has(n.id));
        if (orphans.length) activeLanes.push({ key: "other", title: "OTHER", items: orphans });

        const maxCount = Math.max(...activeLanes.map((l) => l.items.length));
        const colH = maxCount * (PILL_H + PILL_GAP_Y);
        const startY = 64;
        const startX = 24;

        activeLanes.forEach((lane, li) => {
          const colX = startX + li * LANE_PITCH_X;
          const totalH = lane.items.length * (PILL_H + PILL_GAP_Y) - PILL_GAP_Y;
          const y0 = startY + (colH - totalH) / 2;

          lanesMeta.push({
            title: lane.title,
            count: lane.items.length,
            x: colX,
            centerX: colX + PILL_W / 2,
            topY: 22,
            bottomY: startY + colH + 16,
            w: PILL_W,
          });

          lane.items.forEach((n, idx) => {
            const label = n.label || n.type || "Node";
            const py = y0 + idx * (PILL_H + PILL_GAP_Y);
            const pn = {
              id: n.id,
              label,
              name: formatNodeTitle(label, n),
              props: n.props || {},
              laneIdx: li,
              shape: "pill",
              x: colX + PILL_W / 2,
              y: py + PILL_H / 2,
              w: PILL_W,
              h: PILL_H,
              left: colX,
              right: colX + PILL_W,
              top: py,
              bottom: py + PILL_H,
              r: 14,
              color: TYPE_COLORS[label] || "#94a3b8",
            };
            nodesPos.push(pn);
            nodeMap.set(pn.id, pn);
          });
        });

        state.graphBounds = {
          minX: 0,
          minY: 0,
          maxX: Math.max(400, startX * 2 + activeLanes.length * LANE_PITCH_X - (LANE_PITCH_X - PILL_W)),
          maxY: Math.max(320, startY + colH + 34),
        };
      } else if (state.graphLayout === "radial") {
        let root = visibleRaw.find((n) => (n.label || n.type) === "Host") || visibleRaw[0];
        const depthMap = new Map([[root.id, 0]]);
        const q = [root.id];
        while (q.length) {
          const cur = q.shift();
          const d = depthMap.get(cur);
          for (const nb of (rawAdj.get(cur) || [])) {
            if (!depthMap.has(nb)) { depthMap.set(nb, d + 1); q.push(nb); }
          }
        }
        const layers = new Map();
        visibleRaw.forEach((n) => {
          const d = depthMap.has(n.id) ? depthMap.get(n.id) : 4;
          if (!layers.has(d)) layers.set(d, []);
          layers.get(d).push(n);
        });
        const sortedDepths = Array.from(layers.keys()).sort((a, b) => a - b);
        const guideRadii = [];
        let maxR = 110;
        sortedDepths.forEach((d, li) => {
          const arr = layers.get(d);
          const baseR = (d === 0 && arr.length === 1) ? 0 : 54 + (li - (sortedDepths[0] === 0 ? 1 : 0)) * 62;
          if (baseR > 0) guideRadii.push(baseR);
          if (baseR + 14 > maxR) maxR = baseR + 14;
          arr.forEach((n, i) => {
            const label = n.label || n.type || "Node";
            const stagger = arr.length > 16 ? (i % 2 === 0 ? -11 : 11) : 0;
            const r = baseR === 0 ? 0 : baseR + stagger;
            const ang = (2 * Math.PI * i) / arr.length + d * 0.42 - Math.PI / 2;
            const pn = {
              id: n.id, label, name: formatNodeTitle(label, n), props: n.props || {},
              shape: "dot", x: r * Math.cos(ang), y: r * Math.sin(ang),
              r: label === "Host" ? 12 : (label === "WebApp" || label === "Service" || label === "Secret" || label === "DefenseFlaw" ? 8.5 : 6.5),
              color: TYPE_COLORS[label] || "#94a3b8",
            };
            nodesPos.push(pn);
            nodeMap.set(pn.id, pn);
          });
        });
        state.graphGuideRadii = guideRadii;
        state.graphBounds = { minX: -maxR - 46, minY: -maxR - 38, maxX: maxR + 46, maxY: maxR + 38 };
      } else {
        // Compact Concentric Rings
        const groups = new Map();
        visibleRaw.forEach((n) => {
          const l = n.label || n.type || "Node";
          if (!groups.has(l)) groups.set(l, []);
          groups.get(l).push(n);
        });
        const gNames = Array.from(groups.keys()).sort((a, b) => (TYPE_PRIORITY[a] ?? 9) - (TYPE_PRIORITY[b] ?? 9));
        const guideRadii = [];
        let maxR = 120;
        gNames.forEach((gName, gi) => {
          const arr = groups.get(gName);
          const baseR = (gi === 0 && arr.length === 1) ? 0 : 44 + (gi - (gNames.length > 0 && groups.get(gNames[0]).length === 1 ? 1 : 0)) * 36;
          if (baseR > 0) guideRadii.push(baseR);
          if (baseR + 14 > maxR) maxR = baseR + 14;
          arr.forEach((n, i) => {
            const stagger = arr.length > 16 ? (i % 2 === 0 ? -11 : 11) : 0;
            const r = baseR === 0 ? 0 : baseR + stagger;
            const ang = (2 * Math.PI * i) / arr.length + gi * 0.48 - Math.PI / 2;
            const pn = {
              id: n.id, label: gName, name: formatNodeTitle(gName, n), props: n.props || {},
              shape: "dot", x: r * Math.cos(ang), y: r * Math.sin(ang),
              r: gName === "Host" ? 12 : (gName === "WebApp" || gName === "Service" || gName === "Secret" || gName === "DefenseFlaw" ? 8.5 : 6.5),
              color: TYPE_COLORS[gName] || "#94a3b8",
            };
            nodesPos.push(pn);
            nodeMap.set(pn.id, pn);
          });
        });
        state.graphGuideRadii = guideRadii;
        state.graphBounds = { minX: -maxR - 46, minY: -maxR - 38, maxX: maxR + 46, maxY: maxR + 38 };
      }
    }

    const edgesPos = [];
    const adj = new Map();
    validEdges.forEach((e, idx) => {
      const a = nodeMap.get(e.src);
      const b = nodeMap.get(e.dst);
      if (!a || !b) return;
      edgesPos.push({ a, b, type: e.type, key: `${e.src}->${e.dst}` });
      if (!adj.has(a.id)) adj.set(a.id, []);
      if (!adj.has(b.id)) adj.set(b.id, []);
      adj.get(a.id).push({ neighborId: b.id, edgeIdx: idx, type: e.type, dir: "out" });
      adj.get(b.id).push({ neighborId: a.id, edgeIdx: idx, type: e.type, dir: "in" });
    });

    state.graphNodesPos = nodesPos;
    state.graphEdgesPos = edgesPos;
    state.graphLanesMeta = lanesMeta;
    state.graphNodeMap = nodeMap;
    state.graphAdj = adj;

    if (resetCamera) fitGraphToView();
    renderGraphFrame();

    // Interactive Legend
    const legBox = $("graphLegend");
    const typeKeys = Object.keys(allTypeCounts).sort((a, b) => (TYPE_PRIORITY[a] ?? 9) - (TYPE_PRIORITY[b] ?? 9));
    legBox.innerHTML = typeKeys.map((t) => `
      <span class="leg-item ${state.graphHiddenTypes.has(t) ? "muted" : ""}" data-leg-type="${esc(t)}" title="Toggle ${esc(t)} visibility">
        <span class="leg-dot" style="background:${TYPE_COLORS[t] || "#94a3b8"};"></span>
        ${esc(t)} (${allTypeCounts[t]})
      </span>
    `).join("");
    legBox.querySelectorAll("[data-leg-type]").forEach((el) => {
      el.addEventListener("click", () => {
        const t = el.dataset.legType;
        if (state.graphHiddenTypes.has(t)) state.graphHiddenTypes.delete(t);
        else state.graphHiddenTypes.add(t);
        buildAndDrawGraph(true);
      });
    });

    const note = state.graphRawNodes.length > subset.length
      ? ` (${state.graphDensity === "focus" ? "Focus" : "Full"}: ${subset.length} of ${state.graphRawNodes.length})`
      : "";
    $("graphMetaStats").textContent = `${nodesPos.length} nodes${note} · ${edgesPos.length} edges`;
  }

  function computeNeighborhood(focusId, maxHops) {
    const nodes = new Set([focusId]);
    const queue = [{ id: focusId, d: 0 }];
    while (queue.length) {
      const { id, d } = queue.shift();
      if (d >= maxHops) continue;
      for (const step of (state.graphAdj.get(id) || [])) {
        if (!nodes.has(step.neighborId)) {
          nodes.add(step.neighborId);
          queue.push({ id: step.neighborId, d: d + 1 });
        }
      }
    }
    return nodes;
  }

  function drawRoundedRect(ctx, x, y, w, h, r) {
    ctx.beginPath();
    ctx.moveTo(x + r, y);
    ctx.lineTo(x + w - r, y);
    ctx.quadraticCurveTo(x + w, y, x + w, y + r);
    ctx.lineTo(x + w, y + h - r);
    ctx.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
    ctx.lineTo(x + r, y + h);
    ctx.quadraticCurveTo(x, y + h, x, y + h - r);
    ctx.lineTo(x, y + r);
    ctx.quadraticCurveTo(x, y, x + r, y);
    ctx.closePath();
  }

  function renderGraphFrame() {
    const canvas = $("graphCanvas");
    if (!canvas) return;
    const dpr = window.devicePixelRatio || 1;
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, state.graphCanvasW, state.graphCanvasH);

    if (!state.graphNodesPos.length) {
      ctx.fillStyle = "#6b7280";
      ctx.font = "13px Inter, sans-serif";
      ctx.fillText("No graph nodes available for this assessment.", 24, 44);
      return;
    }

    ctx.save();
    ctx.translate(state.graphPanX, state.graphPanY);
    ctx.scale(state.graphZoom, state.graphZoom);

    // Draw subtle swimlane columns in Attack Flow mode or guide circles in Rings/Radial mode
    if (state.graphLayout === "flow" && state.graphLanesMeta.length) {
      state.graphLanesMeta.forEach((lane) => {
        ctx.fillStyle = "rgba(255, 255, 255, 0.018)";
        drawRoundedRect(ctx, lane.x - 8, lane.topY, lane.w + 16, lane.bottomY - lane.topY, 10);
        ctx.fill();
        ctx.strokeStyle = "rgba(255, 255, 255, 0.045)";
        ctx.lineWidth = 1;
        ctx.stroke();

        ctx.font = "700 9px Inter, system-ui, sans-serif";
        ctx.fillStyle = "rgba(156, 163, 175, 0.80)";
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText(`${lane.title} (${lane.count})`, lane.centerX, lane.topY + 15);
      });
    } else if (Array.isArray(state.graphGuideRadii) && state.graphGuideRadii.length) {
      ctx.save();
      ctx.strokeStyle = "rgba(255, 255, 255, 0.038)";
      ctx.lineWidth = 1 / Math.sqrt(state.graphZoom);
      state.graphGuideRadii.forEach((gr) => {
        ctx.beginPath();
        ctx.arc(0, 0, gr, 0, Math.PI * 2);
        ctx.stroke();
      });
      ctx.restore();
    }

    // Determine spotlight mode
    const searchQ = state.graphSearchQuery.toLowerCase().trim();
    const searchMatches = new Set();
    if (searchQ) {
      state.graphNodesPos.forEach((n) => {
        if (`${n.label} ${n.name} ${n.id}`.toLowerCase().includes(searchQ)) searchMatches.add(n.id);
      });
    }
    const focusId = state.graphHoveredId || state.graphSelectedId;
    const activeNodes = new Set();
    let mode = "normal";
    if (focusId && state.graphNodeMap.has(focusId)) {
      mode = "spotlight";
      computeNeighborhood(focusId, state.graphHops).forEach((id) => activeNodes.add(id));
    } else if (state.graphShowAttackPath && state.graphAttackPathNodes.size) {
      mode = "attackpath";
      state.graphAttackPathNodes.forEach((id) => activeNodes.add(id));
    } else if (searchQ) {
      mode = "search";
      searchMatches.forEach((id) => activeNodes.add(id));
    }
    const hasFocus = mode !== "normal";

    // Prepare edges (dimmed first, active on top)
    const drawEdges = [];
    state.graphEdgesPos.forEach((e) => {
      let isActive = false;
      let stroke = "rgba(148, 163, 184, 0.22)";
      let lw = 1.1;
      if (mode === "spotlight") {
        isActive = activeNodes.has(e.a.id) && activeNodes.has(e.b.id) &&
          (state.graphHops === 2 || e.a.id === focusId || e.b.id === focusId);
        stroke = isActive ? "rgba(34, 211, 238, 0.92)" : "rgba(148, 163, 184, 0.045)";
        lw = isActive ? 2.1 : 0.7;
      } else if (mode === "attackpath") {
        isActive = state.graphAttackPathEdges.has(e.key);
        stroke = isActive ? "rgba(255, 42, 77, 0.95)" : "rgba(148, 163, 184, 0.05)";
        lw = isActive ? 2.3 : 0.7;
      } else if (mode === "search") {
        isActive = searchMatches.has(e.a.id) || searchMatches.has(e.b.id);
        stroke = isActive ? "rgba(245, 158, 11, 0.75)" : "rgba(148, 163, 184, 0.05)";
        lw = isActive ? 1.8 : 0.7;
      }
      drawEdges.push({ e, isActive, stroke, lw });
    });
    drawEdges.sort((x, y) => Number(x.isActive) - Number(y.isActive));

    const activeLabelCandidates = [];
    drawEdges.forEach(({ e, isActive, stroke, lw }) => {
      let x1 = e.a.x, y1 = e.a.y, x2 = e.b.x, y2 = e.b.y;
      let cp1x, cp1y, cp2x, cp2y;

      if (e.a.shape === "pill" && e.b.shape === "pill") {
        if (e.a.laneIdx < e.b.laneIdx) {
          x1 = e.a.right; x2 = e.b.left;
          const dx = Math.max(36, (x2 - x1) * 0.48);
          cp1x = x1 + dx; cp1y = y1; cp2x = x2 - dx; cp2y = y2;
        } else if (e.a.laneIdx > e.b.laneIdx) {
          x1 = e.a.left; x2 = e.b.right;
          const dx = Math.max(36, (x1 - x2) * 0.48);
          cp1x = x1 - dx; cp1y = y1; cp2x = x2 + dx; cp2y = y2;
        } else {
          // Same lane arc on the right side
          x1 = e.a.right; x2 = e.b.right;
          cp1x = x1 + 36; cp1y = y1; cp2x = x2 + 36; cp2y = y2;
        }
        ctx.beginPath();
        ctx.moveTo(x1, y1);
        ctx.bezierCurveTo(cp1x, cp1y, cp2x, cp2y, x2, y2);
        ctx.strokeStyle = stroke;
        ctx.lineWidth = lw;
        ctx.stroke();

        // Crisp arrowhead at target end for active edges
        if (isActive && (mode === "spotlight" || mode === "attackpath")) {
          const tAng = Math.atan2(y2 - cp2y, x2 - cp2x);
          const hl = 6.5;
          ctx.beginPath();
          ctx.moveTo(x2, y2);
          ctx.lineTo(x2 - hl * Math.cos(tAng - 0.42), y2 - hl * Math.sin(tAng - 0.42));
          ctx.lineTo(x2 - hl * Math.cos(tAng + 0.42), y2 - hl * Math.sin(tAng + 0.42));
          ctx.closePath();
          ctx.fillStyle = mode === "attackpath" ? "#ff2a4d" : "#22d3ee";
          ctx.fill();
        }
      } else {
        ctx.beginPath();
        ctx.moveTo(x1, y1);
        ctx.lineTo(x2, y2);
        ctx.strokeStyle = stroke;
        ctx.lineWidth = lw;
        ctx.stroke();
      }

      if (isActive && (mode === "spotlight" || mode === "attackpath") && e.type) {
        activeLabelCandidates.push({
          mx: (x1 + x2) / 2,
          my: (y1 + y2) / 2,
          type: e.type,
        });
      }
    });

    // Draw nodes
    state.graphNodesPos.forEach((n) => {
      const isFocus = n.id === focusId;
      const isActive = !hasFocus || activeNodes.has(n.id);
      ctx.save();
      ctx.globalAlpha = hasFocus && !isActive ? 0.11 : 1.0;

      if (n.shape === "pill") {
        // Subtle glow for focused/attack-path nodes
        if (isFocus || (mode === "attackpath" && isActive)) {
          ctx.shadowColor = mode === "attackpath" && !isFocus ? "rgba(255,42,77,0.75)" : "rgba(34,211,238,0.85)";
          ctx.shadowBlur = isFocus ? 16 : 10;
        }
        drawRoundedRect(ctx, n.left, n.top, n.w, n.h, 7);
        ctx.fillStyle = isFocus ? "#1f1a2c" : "#111018";
        ctx.fill();
        ctx.shadowBlur = 0;

        ctx.strokeStyle = isFocus
          ? "#ffffff"
          : (mode === "attackpath" && isActive)
            ? "#ff2a4d"
            : (mode === "spotlight" && isActive)
              ? "#22d3ee"
              : (mode === "search" && isActive)
                ? "#f59e0b"
                : "rgba(255, 255, 255, 0.14)";
        ctx.lineWidth = isFocus ? 1.8 : (hasFocus && isActive ? 1.4 : 1);
        ctx.stroke();

        // Colored left accent dot
        ctx.beginPath();
        ctx.arc(n.left + 12, n.y, 4, 0, Math.PI * 2);
        ctx.fillStyle = n.color;
        ctx.fill();

        // Clean single-line truncated title
        ctx.font = `${isFocus ? "700" : "600"} 11px Inter, system-ui, sans-serif`;
        ctx.fillStyle = isFocus ? "#ffffff" : "#e5e7eb";
        ctx.textAlign = "left";
        ctx.textBaseline = "middle";
        const text = truncateFit(ctx, n.name, n.w - 30);
        ctx.fillText(text, n.left + 22, n.y + 0.5);
      } else {
        // Dot mode (Radial Tree / Rings)
        if (isFocus || (mode === "attackpath" && isActive) || (n.label === "Host" && !hasFocus)) {
          ctx.beginPath();
          ctx.arc(n.x, n.y, n.r + (isFocus ? 7 : 5), 0, Math.PI * 2);
          ctx.fillStyle = isFocus ? "rgba(34, 211, 238, 0.25)" : "rgba(255, 42, 77, 0.22)";
          ctx.fill();
        }
        ctx.beginPath();
        ctx.arc(n.x, n.y, isFocus ? n.r + 2 : n.r, 0, Math.PI * 2);
        ctx.fillStyle = n.color;
        ctx.fill();
        if (isFocus || n.label === "Host") {
          ctx.strokeStyle = "#ffffff";
          ctx.lineWidth = 1.6;
          ctx.stroke();
        }
        if (isFocus || n.label === "Host" || (mode === "spotlight" && activeNodes.size <= 10 && isActive)) {
          const fs = Math.max(10.5, 11 / Math.sqrt(state.graphZoom));
          ctx.font = `600 ${fs}px Inter, system-ui, sans-serif`;
          ctx.textAlign = "center";
          ctx.textBaseline = "top";
          const lbl = truncateFit(ctx, n.name, 145);
          const tw = ctx.measureText(lbl).width;
          ctx.fillStyle = "rgba(6, 6, 9, 0.90)";
          ctx.fillRect(n.x - tw / 2 - 4, n.y + n.r + 4, tw + 8, fs + 5);
          ctx.fillStyle = "#fff";
          ctx.fillText(lbl, n.x, n.y + n.r + 6.5);
        }
      }
      ctx.restore();
    });

    // Edge relationship labels ONLY when <= 5 active edges and vertically well-spaced (zero pileups!)
    if (activeLabelCandidates.length > 0 && activeLabelCandidates.length <= 5) {
      const placedY = [];
      ctx.font = "600 9px Consolas, monospace";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      activeLabelCandidates.forEach((c) => {
        if (placedY.some((py) => Math.abs(py - c.my) < 24)) return;
        placedY.push(c.my);
        const tw = ctx.measureText(c.type).width;
        ctx.fillStyle = "rgba(6, 6, 9, 0.90)";
        drawRoundedRect(ctx, c.mx - tw / 2 - 5, c.my - 8, tw + 10, 16, 4);
        ctx.fill();
        ctx.fillStyle = mode === "attackpath" ? "#fda4af" : "#7dd3fc";
        ctx.fillText(c.type, c.mx, c.my);
      });
    }

    ctx.restore();
  }

  function screenToWorld(mx, my) {
    return { x: (mx - state.graphPanX) / state.graphZoom, y: (my - state.graphPanY) / state.graphZoom };
  }

  function findHitNode(mx, my) {
    const w = screenToWorld(mx, my);
    for (let i = state.graphNodesPos.length - 1; i >= 0; i--) {
      const n = state.graphNodesPos[i];
      if (n.shape === "pill") {
        if (w.x >= n.left && w.x <= n.right && w.y >= n.top && w.y <= n.bottom) return n;
      } else {
        if (Math.hypot(n.x - w.x, n.y - w.y) <= n.r + 6 / state.graphZoom) return n;
      }
    }
    return null;
  }

  function lockAndInspectNode(nodeId) {
    const n = state.graphNodeMap.get(nodeId);
    if (!n) return;
    state.graphSelectedId = nodeId;
    $("graphWorkspace").classList.add("inspector-open");

    const propsEntries = Object.entries(n.props || {}).filter(([, v]) => v !== null && v !== "" && v !== undefined);
    const neighbors = state.graphAdj.get(nodeId) || [];

    $("inspectorBody").innerHTML = `
      <div>
        <span class="badge" style="background:${n.color}26;color:${n.color};border:1px solid ${n.color}66;">${esc(n.label)}</span>
        <div class="insp-title" style="margin-top:6px;">${esc(n.name)}</div>
        <div class="mono-muted" style="margin-top:2px;">ID: ${esc(n.id)}</div>
      </div>
      ${propsEntries.length ? `
        <div>
          <div class="dec-section-label">Properties</div>
          <div class="insp-props">
            ${propsEntries.map(([k, v]) => `
              <div class="insp-prop-row">
                <span class="insp-prop-k">${esc(k)}</span>
                <span class="insp-prop-v">${esc(Array.isArray(v) ? v.join(", ") : typeof v === "object" ? JSON.stringify(v) : String(v))}</span>
              </div>
            `).join("")}
          </div>
        </div>
      ` : ""}
      <div>
        <div class="dec-section-label">Connected Nodes (${neighbors.length})</div>
        <div class="insp-neighbors">
          ${neighbors.length ? neighbors.slice(0, 40).map((nb) => {
            const target = state.graphNodeMap.get(nb.neighborId);
            if (!target) return "";
            const arrow = nb.dir === "out" ? "→" : "←";
            return `
              <button type="button" class="insp-nb-btn" data-jump-node="${esc(target.id)}">
                <div class="insp-nb-top">
                  <span style="color:${target.color};font-weight:700;">${esc(target.label)}</span>
                  <span style="color:var(--dim);">${arrow} ${esc(nb.type || "LINK")}</span>
                </div>
                <div class="insp-nb-name">${esc(target.name)}</div>
              </button>
            `;
          }).join("") : `<div class="dec-empty-note">No connected nodes in current view</div>`}
        </div>
      </div>
    `;
    $("inspectorBody").querySelectorAll("[data-jump-node]").forEach((btn) => {
      btn.addEventListener("click", () => lockAndInspectNode(btn.dataset.jumpNode));
    });
    setTimeout(() => buildAndDrawGraph(false), 20);
  }

  function unlockInspector() {
    state.graphSelectedId = null;
    $("graphWorkspace").classList.remove("inspector-open");
    setTimeout(() => buildAndDrawGraph(false), 20);
  }
  $("btnCloseInspector").addEventListener("click", unlockInspector);

  const gCanvas = $("graphCanvas");
  gCanvas.addEventListener("mousedown", (e) => {
    state.graphDragging = true;
    state.graphDragMoved = false;
    state.graphDragStartX = e.clientX - state.graphPanX;
    state.graphDragStartY = e.clientY - state.graphPanY;
    gCanvas.classList.add("dragging");
  });
  window.addEventListener("mousemove", (e) => {
    if (!state.graphDragging) return;
    const dx = e.clientX - state.graphDragStartX - state.graphPanX;
    const dy = e.clientY - state.graphDragStartY - state.graphPanY;
    if (Math.hypot(dx, dy) > 2) state.graphDragMoved = true;
    state.graphPanX = e.clientX - state.graphDragStartX;
    state.graphPanY = e.clientY - state.graphDragStartY;
    renderGraphFrame();
  });
  window.addEventListener("mouseup", () => {
    if (!state.graphDragging) return;
    state.graphDragging = false;
    gCanvas.classList.remove("dragging");
  });
  gCanvas.addEventListener("click", (e) => {
    if (state.graphDragMoved) return;
    const rect = gCanvas.getBoundingClientRect();
    const hit = findHitNode(e.clientX - rect.left, e.clientY - rect.top);
    if (hit) lockAndInspectNode(hit.id);
    else if (state.graphSelectedId) unlockInspector();
  });
  gCanvas.addEventListener("mousemove", (e) => {
    if (state.graphDragging) { $("graphTooltip").style.display = "none"; return; }
    const rect = gCanvas.getBoundingClientRect();
    const mx = e.clientX - rect.left, my = e.clientY - rect.top;
    const hit = findHitNode(mx, my);
    gCanvas.classList.toggle("pointer", Boolean(hit));
    const nextId = hit ? hit.id : null;
    if (nextId !== state.graphHoveredId) {
      state.graphHoveredId = nextId;
      renderGraphFrame();
    }
    const tip = $("graphTooltip");
    if (hit) {
      const nbs = state.graphAdj.get(hit.id) || [];
      const relSummary = Array.from(new Set(nbs.map((x) => x.type).filter(Boolean))).slice(0, 4).join(", ");
      const loc = hit.props?.location ? `<div style="color:#9ca3af;margin-top:2px;">📍 ${esc(cleanUrlShort(hit.props.location))}</div>` : "";
      const sev = hit.props?.severity ? ` · <span style="color:#fb7185;text-transform:uppercase;">${esc(hit.props.severity)}</span>` : "";
      tip.style.display = "block";
      tip.style.left = `${Math.min(mx + 14, rect.width - 330)}px`;
      tip.style.top = `${Math.max(my - 68, 8)}px`;
      tip.innerHTML = `<strong style="color:${hit.color};">${esc(hit.label)}</strong>${sev} <span style="color:#9ca3af;">(${nbs.length} links)</span><br/>${esc(hit.name)}${loc}${relSummary ? `<div style="color:#7dd3fc;font-size:10px;margin-top:3px;">${esc(relSummary)}</div>` : ""}`;
    } else tip.style.display = "none";
  });
  gCanvas.addEventListener("mouseleave", () => {
    $("graphTooltip").style.display = "none";
    if (state.graphHoveredId) { state.graphHoveredId = null; renderGraphFrame(); }
  });
  gCanvas.addEventListener("wheel", (e) => {
    e.preventDefault();
    const rect = gCanvas.getBoundingClientRect();
    const mx = e.clientX - rect.left, my = e.clientY - rect.top;
    const factor = e.deltaY < 0 ? 1.15 : 0.87;
    const nextZoom = Math.max(0.35, Math.min(3.2, state.graphZoom * factor));
    const wx = (mx - state.graphPanX) / state.graphZoom;
    const wy = (my - state.graphPanY) / state.graphZoom;
    state.graphZoom = nextZoom;
    state.graphPanX = mx - wx * nextZoom;
    state.graphPanY = my - wy * nextZoom;
    renderGraphFrame();
  }, { passive: false });

  // Graph toolbar handlers
  $("graphSearch").addEventListener("input", (e) => { state.graphSearchQuery = e.target.value; renderGraphFrame(); });
  $("btnGraphFocus").addEventListener("click", () => {
    state.graphDensity = "focus";
    $("btnGraphFocus").classList.add("active");
    $("btnGraphFull").classList.remove("active");
    buildAndDrawGraph(true);
  });
  $("btnGraphFull").addEventListener("click", () => {
    state.graphDensity = "full";
    $("btnGraphFull").classList.add("active");
    $("btnGraphFocus").classList.remove("active");
    buildAndDrawGraph(true);
  });
  function setLayoutBtn(mode) {
    state.graphLayout = mode;
    $("btnLayoutFlow").classList.toggle("active", mode === "flow");
    $("btnLayoutRadial").classList.toggle("active", mode === "radial");
    $("btnLayoutRings").classList.toggle("active", mode === "rings");
    buildAndDrawGraph(true);
  }
  $("btnLayoutFlow").addEventListener("click", () => setLayoutBtn("flow"));
  $("btnLayoutRadial").addEventListener("click", () => setLayoutBtn("radial"));
  $("btnLayoutRings").addEventListener("click", () => setLayoutBtn("rings"));
  $("btnHop1").addEventListener("click", () => { state.graphHops = 1; $("btnHop1").classList.add("active"); $("btnHop2").classList.remove("active"); renderGraphFrame(); });
  $("btnHop2").addEventListener("click", () => { state.graphHops = 2; $("btnHop2").classList.add("active"); $("btnHop1").classList.remove("active"); renderGraphFrame(); });
  $("btnHighlightPath").addEventListener("click", () => {
    state.graphShowAttackPath = !state.graphShowAttackPath;
    $("btnHighlightPath").classList.toggle("active", state.graphShowAttackPath);
    if (state.graphShowAttackPath) {
      state.graphSelectedId = null;
      $("graphWorkspace").classList.remove("inspector-open");
    }
    buildAndDrawGraph(false);
  });
  $("btnZoomIn").addEventListener("click", () => { state.graphZoom = Math.min(3.2, state.graphZoom * 1.22); renderGraphFrame(); });
  $("btnZoomOut").addEventListener("click", () => { state.graphZoom = Math.max(0.35, state.graphZoom * 0.82); renderGraphFrame(); });
  $("btnZoomReset").addEventListener("click", () => { fitGraphToView(); renderGraphFrame(); });
  $("btnExportGraphPng").addEventListener("click", () => {
    const out = document.createElement("canvas");
    out.width = gCanvas.width; out.height = gCanvas.height;
    const octx = out.getContext("2d");
    octx.fillStyle = "#060609"; octx.fillRect(0, 0, out.width, out.height);
    octx.drawImage(gCanvas, 0, 0);
    octx.fillStyle = "rgba(255,255,255,0.78)";
    octx.font = "bold 18px Inter, sans-serif";
    octx.fillText(`CyBrain Attack Graph — ${state.currentReport?.run_id || ""}`, 24, 30);
    const a = document.createElement("a");
    a.href = out.toDataURL("image/png");
    a.download = `CyBrain_AttackGraph_${state.currentReport?.run_id || "run"}.png`;
    a.click();
  });
  window.addEventListener("resize", () => {
    if ($("sub-graph").classList.contains("active")) buildAndDrawGraph(true);
  });

  // --- Compare Two Assessments Modal ---
  async function openCompareModal(preA = null, preB = null) {
    if (state.runsList.length < 2) return;
    const selA = $("compareRunA");
    const selB = $("compareRunB");
    selA.innerHTML = ""; selB.innerHTML = "";
    state.runsList.forEach((r) => {
      const k = runKeyOf(r);
      const lbl = `${r.target_url || r.target_domain || r.run_id} (${r.timestamp})`;
      selA.add(new Option(lbl, k));
      selB.add(new Option(lbl, k));
    });
    selA.value = preA || runKeyOf(state.runsList[1]);
    selB.value = preB || runKeyOf(state.runsList[0]);
    $("compareModal").style.display = "flex";
    await renderComparison();
  }
  async function renderComparison() {
    const keyA = $("compareRunA").value, keyB = $("compareRunB").value;
    if (!keyA || !keyB) return;
    $("compareBody").innerHTML = `<div class="empty">Loading assessments...</div>`;
    try {
      const [repA, repB] = await Promise.all([
        fetch(`/api/runs/${encodeURIComponent(keyA)}`).then((r) => r.json()),
        fetch(`/api/runs/${encodeURIComponent(keyB)}`).then((r) => r.json()),
      ]);
      const scoreA = computeExposureScore(repA), scoreB = computeExposureScore(repB);
      const cA = repA.counts || {}, cB = repB.counts || {};
      const gA = repA.graph_seed || {}, gB = repB.graph_seed || {};
      const wA = repA.attack_surface?.web_attack_targets || {}, wB = repB.attack_surface?.web_attack_targets || {};
      const cnt = (w, k) => (Array.isArray(w[k]) ? w[k].length : (w[k]?.candidates?.length || 0));
      const dHtml = (a, b) => (b - a > 0 ? `<span class="delta-pos">+${b - a}</span>` : b - a < 0 ? `<span class="delta-neg">${b - a}</span>` : `<span class="delta-zero">0</span>`);
      const metrics = [
        ["Exposure Score", scoreA.score, scoreB.score],
        ["Open Services", cA.services || 0, cB.services || 0],
        ["Live Assets", cA.live_urls || 0, cB.live_urls || 0],
        ["Crawled URLs", cA.crawled_urls || 0, cB.crawled_urls || 0],
        ["Forms", cA.forms || 0, cB.forms || 0],
        ["Hidden Paths", cA.hidden_interesting_paths || 0, cB.hidden_interesting_paths || 0],
        ["Exposed Secrets", (cA.js_secrets || 0) + (cA.exposed_secrets || 0), (cB.js_secrets || 0) + (cB.exposed_secrets || 0)],
        ["Graph Nodes", (gA.nodes || []).length, (gB.nodes || []).length],
      ];
      const allClasses = Array.from(new Set([...Object.keys(wA), ...Object.keys(wB)]));
      $("compareBody").innerHTML = `
        <div class="table-wrap"><table><thead><tr><th>Metric</th><th>A (${esc(repA.run_id)})</th><th>B (${esc(repB.run_id)})</th><th>Delta</th></tr></thead>
        <tbody>${metrics.map(([n, a, b]) => `<tr><td><strong>${esc(n)}</strong></td><td class="mono">${a}</td><td class="mono">${b}</td><td>${dHtml(a, b)}</td></tr>`).join("")}</tbody></table></div>
        <div class="table-wrap"><table><thead><tr><th>Attack Class</th><th>Run A</th><th>Run B</th><th>Delta</th></tr></thead>
        <tbody>${allClasses.map((k) => { const a = cnt(wA, k), b = cnt(wB, k); return `<tr><td class="mono">${esc(CLASS_LABELS[k] || k)}</td><td class="mono">${a}</td><td class="mono">${b}</td><td>${dHtml(a, b)}</td></tr>`; }).join("")}</tbody></table></div>
      `;
    } catch (err) {
      $("compareBody").innerHTML = `<div class="empty">Failed to load assessments: ${esc(err)}</div>`;
    }
  }
  $("btnCompareRuns").addEventListener("click", () => openCompareModal());
  $("btnCloseCompare").addEventListener("click", () => { $("compareModal").style.display = "none"; });
  $("compareModal").addEventListener("click", (e) => { if (e.target === $("compareModal")) $("compareModal").style.display = "none"; });
  $("compareRunA").addEventListener("change", renderComparison);
  $("compareRunB").addEventListener("change", renderComparison);

  // --- Executive HTML Report Export ---
  function exportExecutiveHtml(r) {
    if (!r) return;
    const risk = computeExposureScore(r);
    const c = r.counts || {};
    const pr = r.llm_decisions?.post_recon || {};
    const svcs = r.attack_surface?.services || [];
    const wat = r.attack_surface?.web_attack_targets || {};
    const notes = r.exposure_notes || [];
    const html = `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"/><title>CyBrain Executive Report — ${esc(r.run_id)}</title>
<style>body{font-family:system-ui,sans-serif;max-width:960px;margin:32px auto;padding:0 20px;color:#111827;line-height:1.5}header{border-bottom:3px solid #e11d48;padding-bottom:14px;margin-bottom:24px;display:flex;justify-content:space-between;align-items:flex-end}h1{margin:0;font-size:26px}.badge{display:inline-block;padding:4px 10px;border-radius:999px;font-weight:700;font-size:12px;background:#fee2e2;color:#991b1b}.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:22px}.card{border:1px solid #e5e7eb;border-radius:10px;padding:14px;background:#f9fafb}.num{font-size:24px;font-weight:800}table{width:100%;border-collapse:collapse;margin:12px 0 22px;font-size:13px}th,td{border:1px solid #e5e7eb;padding:8px 10px;text-align:left}th{background:#f3f4f6}code{font-family:monospace;background:#f3f4f6;padding:1px 5px;border-radius:4px}.alert{border-left:4px solid #e11d48;background:#fff1f2;padding:8px 12px;margin-bottom:6px;font-size:12.5px}</style></head><body>
<header><div><h1>CyBrain Executive Security Report</h1><div>Target: <code>${esc(r.scope?.active_url || r.scope?.active_host || r.scope?.passive_domain)}</code> · Run ID: <code>${esc(r.run_id)}</code></div></div><div><span class="badge">Exposure Score: ${risk.score}/100 (${esc(risk.level)})</span></div></header>
<div class="grid"><div class="card"><div class="num">${c.services ?? 0}</div><div>Open Services</div></div><div class="card"><div class="num">${c.crawled_urls ?? 0}</div><div>Crawled URLs</div></div><div class="card"><div class="num">${c.hidden_interesting_paths ?? 0}</div><div>Hidden Paths</div></div><div class="card"><div class="num">${(c.js_secrets ?? 0) + (c.exposed_secrets ?? 0)}</div><div>Exposed Secrets</div></div></div>
<h2>AI Priority Attack Vector</h2><div class="card"><div><strong>Primary Entry Point:</strong> <code>${esc(pr.attack_path || "N/A")}</code></div><p>${esc(pr.rationale || "No executive AI rationale recorded.")}</p></div>
<h2>Critical Exposure Alerts (${notes.length})</h2>${notes.slice(0, 15).map((n) => `<div class="alert">${esc(n)}</div>`).join("") || "<p>None flagged.</p>"}
<h2>Service Inventory</h2><table><thead><tr><th>Port</th><th>Product / Version</th><th>Lookup Key</th><th>Confidence</th></tr></thead><tbody>${svcs.map((s) => `<tr><td>${esc(s.port)}/${esc(s.protocol)}</td><td>${esc(s.product)} ${esc(s.version)}</td><td><code>${esc(s.cve_lookup_key)}</code></td><td>${esc(s.match_confidence)}</td></tr>`).join("") || "<tr><td colspan='4'>None</td></tr>"}</tbody></table>
<h2>Web Attack Vectors</h2><table><thead><tr><th>Class</th><th>Flagged Targets</th></tr></thead><tbody>${Object.entries(wat).map(([k, v]) => `<tr><td>${esc(CLASS_LABELS[k] || k)}</td><td>${Array.isArray(v) ? v.length : (v?.candidates?.length || 0)}</td></tr>`).join("")}</tbody></table>
<p style="font-size:11px;color:#6b7280;">Generated by CyBrain Attack Surface Intelligence · ${new Date().toISOString()}</p></body></html>`;
    downloadBlob(html, `CyBrain_Report_${r.run_id || "assessment"}.html`, "text/html");
  }
  $("btnExportReport").addEventListener("click", () => exportExecutiveHtml(state.currentReport));

  function downloadCurrentJson() {
    if (state.currentReport) downloadBlob(JSON.stringify(state.currentReport, null, 2), `${state.currentReport.run_id || "unified_recon"}.json`, "application/json");
  }
  $("btnDownloadJson").addEventListener("click", downloadCurrentJson);
  $("btnDownloadJsonRaw").addEventListener("click", downloadCurrentJson);
  $("btnCopyJson").addEventListener("click", () => {
    if (state.currentReport) copyText(JSON.stringify(state.currentReport, null, 2), $("btnCopyJson"));
  });

  // --- Init ---
  (async function init() {
    setEngineMode("full");
    renderSavedTargets();
    await loadStatus();
    await loadRunsList();
    connectStream();
  })();
})();
