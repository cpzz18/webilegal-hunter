const state = {
  lastPoppedIds: [],
  cooldownTimerId: null,
  sheetsLoaded: false,
  rateSamples: [],
  seenFindingIds: new Set(),
  findingsBooted: false,
  seenNotifIds: new Set(),
  notifBooted: false,
  unreadNotifCount: 0,
  notificationsHistory: [],
  statsInFlight: false,
  findingsInFlight: false,
  pollTimerId: null,
  itemCatalog: [],
  claimsChecklistInitialized: false,
  currentInvestigation: null,
  revisionLoadToken: 0,
  revisionLoadingId: "",
  revisionLoadError: "",
  revisionClaimsToApply: null,
  activeImportedCluster: null,
  savedDossiers: [],
  envGuard: null,
  quotaStatus: null,
  lastBuiltSubmissionId: "",
  quotaCooldownUntil: 0,
  quotaTimerId: null,
};

const $ = (id) => document.getElementById(id);

function formatEpochTime(tsSeconds) {
  const tsMs =
    typeof tsSeconds === "number" && Number.isFinite(tsSeconds)
      ? tsSeconds * 1000
      : Date.now();
  const dt = new Date(tsMs);
  const now = new Date();
  const sameDay = dt.toDateString() === now.toDateString();
  const clock = dt.toLocaleTimeString("id-ID", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
  if (sameDay) return clock;
  const dayPart = dt.toLocaleDateString("id-ID", {
    day: "2-digit",
    month: "short",
  });
  return `${dayPart} ${clock}`;
}

function formatTimeLabel(isoStr) {
  if (!isoStr) return "";
  const dt = new Date(isoStr);
  if (Number.isNaN(dt.getTime())) return isoStr;
  return formatEpochTime(dt.getTime() / 1000);
}

function updateNotifBadge() {
  const badge = $("notif-badge");
  if (state.unreadNotifCount > 0) {
    badge.textContent =
      state.unreadNotifCount > 99 ? "99+" : String(state.unreadNotifCount);
    badge.classList.add("is-visible");
    const hasAlert = state.notificationsHistory.some(
      (ev) => ev.level === "error" || ev.level === "warning"
    );
    badge.classList.toggle("has-alert", hasAlert);
  } else {
    badge.classList.remove("is-visible", "has-alert");
  }
}

function pushPopup({
  id = "",
  level = "info",
  title = "Info",
  message = "",
  timestamp = Date.now() / 1000,
  sticky = false,
}) {
  const stack = $("popup-stack");
  if (!stack) return;

  const card = document.createElement("div");
  const safeLevel = ["success", "warning", "error", "info"].includes(level)
    ? level
    : "info";
  card.className = `popup-card is-${safeLevel}`;
  if (id) card.dataset.popupId = id;

  const head = document.createElement("div");
  head.className = "popup-head";
  const titleEl = document.createElement("span");
  titleEl.className = "popup-title";
  titleEl.textContent = title;

  const meta = document.createElement("div");
  meta.className = "popup-meta";
  const timeEl = document.createElement("span");
  timeEl.className = "popup-time";
  timeEl.textContent = formatEpochTime(timestamp);
  const closeBtn = document.createElement("button");
  closeBtn.type = "button";
  closeBtn.className = "popup-close";
  closeBtn.setAttribute("aria-label", "Tutup notifikasi");
  closeBtn.textContent = "×";
  closeBtn.addEventListener("click", () => card.remove());

  meta.appendChild(timeEl);
  meta.appendChild(closeBtn);
  head.appendChild(titleEl);
  head.appendChild(meta);

  const msgEl = document.createElement("div");
  msgEl.className = "popup-msg";
  msgEl.textContent = message;

  card.appendChild(head);
  card.appendChild(msgEl);
  stack.prepend(card);

  while (stack.children.length > 4) {
    stack.lastElementChild.remove();
  }

  if (!sticky && safeLevel !== "error" && safeLevel !== "warning") {
    setTimeout(() => {
      if (card.parentNode) card.remove();
    }, 8000);
  }
}

function renderNotificationModal() {
  const list = $("notif-history-list");
  list.textContent = "";
  if (!state.notificationsHistory.length) {
    const empty = document.createElement("div");
    empty.className = "submeta";
    empty.textContent = "Belum ada riwayat limit AI atau URLScan.";
    list.appendChild(empty);
    return;
  }
  for (const ev of state.notificationsHistory) {
    const safeLevel = ["success", "warning", "error", "info"].includes(ev.level)
      ? ev.level
      : "info";
    const row = document.createElement("div");
    row.className = `notif-history-item is-${safeLevel}`;

    const head = document.createElement("div");
    head.className = "popup-head";
    const titleEl = document.createElement("span");
    titleEl.className = "popup-title";
    titleEl.textContent = ev.title || ev.code || "Notifikasi";
    const timeEl = document.createElement("span");
    timeEl.className = "popup-time";
    timeEl.textContent = formatEpochTime(ev.timestamp);
    head.appendChild(titleEl);
    head.appendChild(timeEl);

    const msgEl = document.createElement("div");
    msgEl.className = "popup-msg";
    msgEl.textContent = ev.message || "";

    row.appendChild(head);
    row.appendChild(msgEl);
    list.appendChild(row);
  }
}

const _POPUP_NOTIF_CODES = new Set([
  "AI_RATE_LIMIT",
  "URLSCAN_RATE_LIMIT",
  "URLSCAN_AUTH_ERROR",
  "URLSCAN_UNAVAILABLE",
]);

function syncNotifications(items) {
  const normalized = [];
  for (const ev of items || []) {
    if (!ev || !ev.id || !_POPUP_NOTIF_CODES.has(ev.code)) continue;
    normalized.push(ev);
  }

  normalized.sort((a, b) => Number(b.timestamp || 0) - Number(a.timestamp || 0));
  state.notificationsHistory = normalized.slice(0, 50);

  const modalOpen = $("notif-modal-backdrop").classList.contains("is-open");
  state.unreadNotifCount = modalOpen
    ? 0
    : normalized.filter((ev) => !ev.is_read).length;

  const freshItems = [];
  for (const ev of normalized) {
    if (state.seenNotifIds.has(ev.id)) continue;
    state.seenNotifIds.add(ev.id);
    if (!ev.is_read) {
      freshItems.push(ev);
    }
  }
  state.notifBooted = true;

  if (freshItems.length) {
    for (const ev of freshItems.slice(0, 4).reverse()) {
      pushPopup({
        id: ev.id,
        level: ev.level,
        title: ev.title || ev.code,
        message: ev.message,
        timestamp: ev.timestamp,
        sticky: true,
      });
    }
  }
  updateNotifBadge();
  if (modalOpen) {
    renderNotificationModal();
  }
}

async function api(path, opts = {}) {
  const resp = await fetch(path, {
    cache: "no-store",
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    ...opts,
  });
  const payload = await resp.json().catch(() => ({}));
  if (!resp.ok) throw new Error(payload.detail || `HTTP ${resp.status}`);
  return payload.data;
}

function updateRate(totalValid) {
  const now = Date.now();
  state.rateSamples.push({ t: now, count: totalValid });
  const cutoff = now - 5 * 60 * 1000;
  while (state.rateSamples.length > 2 && state.rateSamples[0].t < cutoff) {
    state.rateSamples.shift();
  }
  const badge = $("m-rate");
  if (state.rateSamples.length < 2) {
    badge.classList.remove("is-visible");
    return;
  }
  const first = state.rateSamples[0];
  const elapsedMin = (now - first.t) / 60000;
  const diff = totalValid - first.count;
  if (elapsedMin >= 0.15 && diff > 0) {
    badge.textContent = `+${(diff / elapsedMin).toFixed(1)}/mnt`;
    badge.classList.add("is-visible");
  } else {
    badge.classList.remove("is-visible");
  }
}

function startCooldownTimer(count) {
  const box = $("cooldown-box");
  const fill = $("cooldown-fill");
  const timerTxt = $("cooldown-timer");
  const label = $("cooldown-text");
  box.classList.add("is-active");
  clearInterval(state.cooldownTimerId);
  const start = performance.now();
  const duration = 3000;
  state.cooldownTimerId = setInterval(() => {
    const elapsed = performance.now() - start;
    const pct = Math.min(100, (elapsed / duration) * 100);
    const rem = Math.max(0, (duration - elapsed) / 1000);
    fill.style.width = `${pct}%`;
    timerTxt.textContent = `${rem.toFixed(1)}s`;
    if (elapsed >= duration) {
      clearInterval(state.cooldownTimerId);
      label.textContent = `${count} link tersalin, siap ambil batch berikutnya`;
    } else {
      label.textContent = `${count} link tersalin, jeda form 3 detik...`;
    }
  }, 60);
}

async function loadLatestFindings() {
  if (state.findingsInFlight) return;
  state.findingsInFlight = true;
  try {
    const data = await api("/api/results?limit=8&sort=latest");
    const feed = $("latest-feed");
    feed.textContent = "";
    const items = data.items || [];
    $("latest-updated-at").textContent = `Update ${formatEpochTime(Date.now() / 1000)}`;
    if (!items.length) {
      const empty = document.createElement("div");
      empty.className = "submeta";
      empty.textContent = "Belum ada link valid pada antrean.";
      feed.appendChild(empty);
      return;
    }
    for (const it of items) {
      const isNew = state.findingsBooted && !state.seenFindingIds.has(it.id);
      state.seenFindingIds.add(it.id);

      const row = document.createElement("div");
      row.className = `feed-item${isNew ? " is-new" : ""}`;

      const top = document.createElement("div");
      top.className = "feed-top";
      const urlEl = document.createElement("span");
      urlEl.className = "feed-url";
      urlEl.textContent = it.submit_url;

      const reason = String(it.judge_reason || "");
      const isAiApproved =
        Number(it.ai_confidence || 0) > 0 &&
        !reason.startsWith("Fast-track") &&
        !reason.startsWith("Fallback") &&
        !reason.startsWith("Dimigrasi");
      const verMethod = isAiApproved ? "AI" : "Fast-Track";

      const scoreEl = document.createElement("span");
      scoreEl.className = "feed-score";
      scoreEl.textContent = `${it.category}, skor ${it.heuristic_score}`;

      top.appendChild(urlEl);
      top.appendChild(scoreEl);

      const meta = document.createElement("div");
      meta.className = "feed-meta";
      const timePart = formatTimeLabel(it.verified_at);
      const titlePart = (it.page_title || "-").slice(0, 80);
      meta.textContent = `${verMethod}, ${it.source}${timePart ? `, ${timePart}` : ""}, ${titlePart}`;

      row.appendChild(top);
      row.appendChild(meta);
      feed.appendChild(row);
    }
    state.findingsBooted = true;
  } catch (_) {
  } finally {
    state.findingsInFlight = false;
  }
}

async function refreshStats() {
  if (state.statsInFlight) return;
  state.statsInFlight = true;
  try {
    const data = await api("/api/stats");
    const st = data.stats;
    const bs = st.by_status || {};
    const w = data.workers || {};

    const queued = bs.queued || 0;
    const needsAi = bs.needs_ai || 0;
    const csvCount = w.csv_count ?? 0;

    $("m-queued").textContent = queued;
    $("m-csv").textContent = csvCount;
    $("m-pending").textContent = (bs.discovered || 0) + (bs.verifying || 0);
    $("m-needs-ai").textContent = needsAi;
    $("m-needs-ai").className = `stat-val ${needsAi > 50 ? "is-warn" : ""}`;
    $("m-submitted").textContent = bs.submitted || 0;
    $("m-dropped").textContent =
      (bs.rejected_local || 0) + (bs.dead || 0) + (bs.excluded || 0);
    updateRate(csvCount);

    const vt = w.verifier_telemetry || {};
    const checkedTotal = Number(vt.checked_total || 0);
    $("worker-pill").textContent = w.verifier_running
      ? checkedTotal > 0
        ? `Verifier: ON · ${checkedTotal} cek`
        : "Verifier: ON"
      : "Verifier: Off";
    $("worker-pill").className = `pill ${w.verifier_running ? "is-ok" : ""}`;
    $("collector-pill").textContent = `Auto-Scraper: ${w.collectors_running ? "ON" : "Off"}`;
    $("collector-pill").className = `pill ${w.collectors_running ? "is-ok" : ""}`;
    $("proxy-pill").textContent = `Proxy: ${data.proxy_configured ? "Aktif" : "Direct"}`;
    $("proxy-pill").className = `pill ${data.proxy_configured ? "is-ok" : "is-warn"}`;

    if (!state.sheetsLoaded) {
      $("sheet-urls").value = (data.sheet_urls || []).join("\n");
      state.sheetsLoaded = true;
    }

    const aiBox = $("ai-stats");
    aiBox.textContent = "";
    const providers = data.ai_providers || [];
    const healthyCount = providers.filter(
      (p) => !p.disabled && !p.cooling_down
    ).length;
    $("ai-summary").textContent = providers.length
      ? `${healthyCount}/${providers.length} model siap`
      : "Mode deterministik";

    if (!providers.length) {
      const empty = document.createElement("div");
      empty.className = "submeta";
      empty.textContent = "Tidak ada API key terpasang.";
      aiBox.appendChild(empty);
    } else {
      providers.forEach((pr, idx) => {
        const row = document.createElement("div");
        row.className = "ai-row";
        const top = document.createElement("div");
        top.className = "ai-row-top";

        const nameEl = document.createElement("span");
        nameEl.className = "ai-name";
        nameEl.textContent = `${idx + 1}. ${pr.name}`;

        const metaEl = document.createElement("span");
        let metaClass = "ai-meta";
        let statusText = `ok ${pr.success_count}`;
        if (pr.disabled) {
          metaClass += " is-bad";
          statusText = `mati (${pr.last_error})`;
        } else if (pr.cooling_down) {
          metaClass += " is-warn";
          statusText = `cooldown ${pr.cooldown_remaining_s}s`;
        } else if (pr.success_count > 0) {
          metaClass += " is-ok";
          if (pr.failover_count > 0) {
            statusText = `ok ${pr.success_count}, failover ${pr.failover_count}`;
          }
        } else if (pr.failover_count > 0) {
          statusText = `failover ${pr.failover_count}`;
        }
        metaEl.className = metaClass;
        metaEl.textContent = `${statusText} (${pr.api_key_masked})`;
        top.appendChild(nameEl);
        top.appendChild(metaEl);
        row.appendChild(top);

        if (pr.hint) {
          const hintEl = document.createElement("div");
          hintEl.className = "ai-hint";
          hintEl.textContent = pr.hint;
          row.appendChild(hintEl);
        }
        aiBox.appendChild(row);
      });
    }

    const warningPanel = $("warning-panel");
    warningPanel.textContent = "";
    const warnings = data.warnings || [];
    warningPanel.hidden = warnings.length === 0;
    for (const warning of warnings) {
      const item = document.createElement("div");
      item.className = `warning-item${warning.level === "error" ? " is-error" : ""}`;
      const msgSpan = document.createElement("span");
      msgSpan.textContent = warning.message;
      item.appendChild(msgSpan);
      if (warning.timestamp) {
        const tsSpan = document.createElement("span");
        tsSpan.className = "warning-time";
        tsSpan.textContent = formatEpochTime(warning.timestamp);
        item.appendChild(tsSpan);
      }
      warningPanel.appendChild(item);
    }
    syncNotifications(data.notifications || []);

    const srcBox = $("source-stats");
    srcBox.textContent = "";
    const sources = st.sources || [];
    if (!sources.length) {
      const empty = document.createElement("div");
      empty.className = "submeta";
      empty.textContent = "Belum ada data sumber.";
      srcBox.appendChild(empty);
    } else {
      for (const s of sources) {
        const total = s.total || 0;
        const valid = s.ready_or_sent || 0;
        const pct = total > 0 ? Math.round((valid / total) * 100) : 0;

        const wrap = document.createElement("div");
        wrap.className = "src-item";

        const row = document.createElement("div");
        row.className = "src-row";
        const nameEl = document.createElement("span");
        nameEl.className = "src-name";
        nameEl.textContent = s.source;
        const numsEl = document.createElement("span");
        numsEl.className = "src-nums";
        numsEl.textContent = `${valid}/${total} (${pct}%)`;
        row.appendChild(nameEl);
        row.appendChild(numsEl);

        const track = document.createElement("div");
        track.className = "bar-track";
        const fill = document.createElement("div");
        fill.className = "bar-fill";
        fill.style.width = `${pct}%`;
        track.appendChild(fill);

        wrap.appendChild(row);
        wrap.appendChild(track);
        srcBox.appendChild(wrap);
      }
    }

    const catBox = $("category-stats");
    catBox.textContent = "";
    const cats = Object.entries(st.by_category || {}).sort((a, b) => b[1] - a[1]);
    if (!cats.length) {
      const empty = document.createElement("div");
      empty.className = "submeta";
      empty.textContent = "Belum ada kategori terklasifikasi.";
      catBox.appendChild(empty);
    } else {
      for (const [catName, count] of cats) {
        const row = document.createElement("div");
        row.className = "cat-row";
        const labelEl = document.createElement("span");
        labelEl.className = "src-name";
        labelEl.textContent = catName;
        const valEl = document.createElement("span");
        valEl.className = "cat-count";
        valEl.textContent = count;
        row.appendChild(labelEl);
        row.appendChild(valEl);
        catBox.appendChild(row);
      }
    }
  } catch (_) {
  } finally {
    state.statsInFlight = false;
  }
}

function refreshAll() {
  refreshStats();
  loadLatestFindings();
}

function scheduleNextPoll() {
  clearTimeout(state.pollTimerId);
  const delay = document.hidden ? 20000 : 5000;
  state.pollTimerId = setTimeout(() => {
    refreshAll();
    scheduleNextPoll();
  }, delay);
}

function wireEvents() {
  $("btn-pop-20").addEventListener("click", async () => {
    const data = await api("/api/batch/pop", {
      method: "POST",
      body: JSON.stringify({ limit: 20 }),
    });
    const items = data.items || [];
    if (!items.length) {
      $("cooldown-box").classList.add("is-active");
      $("cooldown-text").textContent = "Belum ada link siap submit";
      $("cooldown-timer").textContent = "0.0s";
      $("cooldown-fill").style.width = "0%";
      return;
    }
    state.lastPoppedIds = items.map((i) => i.id);
    $("btn-undo-pop").disabled = false;
    let clipOk = true;
    try {
      await navigator.clipboard.writeText(items.map((i) => i.submit_url).join("\n"));
    } catch (_) {
      clipOk = false;
    }
    startCooldownTimer(items.length);
    if (!clipOk) {
      $("cooldown-text").textContent = `${items.length} link diambil; clipboard diblokir browser, pakai export CSV/TXT`;
    }
    refreshAll();
  });

  $("btn-undo-pop").addEventListener("click", async () => {
    if (!state.lastPoppedIds.length) return;
    const res = await api("/api/batch/undo", {
      method: "POST",
      body: JSON.stringify({ ids: state.lastPoppedIds }),
    });
    state.lastPoppedIds = [];
    $("btn-undo-pop").disabled = true;
    clearInterval(state.cooldownTimerId);
    $("cooldown-box").classList.add("is-active");
    $("cooldown-text").textContent = `${res.restored} link dikembalikan ke antrean`;
    $("cooldown-timer").textContent = "-";
    $("cooldown-fill").style.width = "0%";
    refreshAll();
  });

  $("btn-run-scrape").addEventListener("click", async () => {
    const custom = $("custom-queries")
      .value.split("\n")
      .map((s) => s.trim())
      .filter(Boolean);
    $("btn-run-scrape").disabled = true;
    $("scrape-result").textContent = "Menjalankan scan urlscan dan IP pivot...";
    try {
      const res = await api("/api/scrape/run", {
        method: "POST",
        body: JSON.stringify({
          sources: ["urlscan", "pivots"],
          custom_queries: custom,
        }),
      });
      const ins = (res.urlscan?.inserted || 0) + (res.ip_pivots?.inserted || 0);
      $("scrape-result").textContent = `${ins} kandidat baru masuk antrean verifikasi.`;
      refreshAll();
    } catch (err) {
      $("scrape-result").textContent = `Gagal: ${err.message}`;
    } finally {
      $("btn-run-scrape").disabled = false;
    }
  });

  $("btn-save-sheets").addEventListener("click", async () => {
    const urls = $("sheet-urls")
      .value.split("\n")
      .map((s) => s.trim())
      .filter(Boolean)
      .slice(0, 4);
    $("btn-save-sheets").disabled = true;
    try {
      const res = await api("/api/sheets/config", {
        method: "POST",
        body: JSON.stringify({ urls }),
      });
      if (!res.urls.length) {
        $("sheet-result").textContent = "Mode lokal aktif.";
      } else {
        const s = res.sync || {};
        $("sheet-result").textContent = `Tersinkron ${s.synced_sheets || 0}/${res.urls.length} sheet, ${s.found_urls || 0} URL, dicegah ${(s.excluded_existing || 0) + (s.excluded_new || 0)}`;
      }
      refreshAll();
    } catch (err) {
      $("sheet-result").textContent = `Gagal: ${err.message}`;
    } finally {
      $("btn-save-sheets").disabled = false;
    }
  });

  $("btn-submit-seeds").addEventListener("click", async () => {
    const text = $("seed-input").value.trim();
    if (!text) return;
    const res = await api("/api/seeds", {
      method: "POST",
      body: JSON.stringify({ text, source: "manual_seed" }),
    });
    $("seed-input").value = "";
    $("seed-result").textContent = `Masuk ${res.inserted} baru, duplikat ${res.duplicates}`;
    refreshAll();
  });

  $("btn-submit-exclude").addEventListener("click", async () => {
    const text = $("exclude-input").value.trim();
    if (!text) return;
    const res = await api("/api/exclude", {
      method: "POST",
      body: JSON.stringify({ text }),
    });
    $("exclude-input").value = "";
    $("exclude-result").textContent = `Dikecualikan ${res.excluded_existing} antrean, ${res.excluded_new} dicegah`;
    refreshAll();
  });

  $("btn-start-workers").addEventListener("click", async () => {
    await api("/api/workers/start", {
      method: "POST",
      body: JSON.stringify({ enable_verifier: true, enable_collectors: true }),
    });
    refreshStats();
  });

  $("btn-stop-workers").addEventListener("click", async () => {
    await api("/api/workers/stop", { method: "POST" });
    refreshStats();
  });

  const backdrop = $("notif-modal-backdrop");
  const closeModal = () => {
    backdrop.classList.remove("is-open");
    $("btn-notif-history").focus();
  };

  const markInboxRead = () => {
    state.unreadNotifCount = 0;
    state.notificationsHistory.forEach((ev) => {
      ev.is_read = true;
    });
    updateNotifBadge();
    api("/api/notifications/read", { method: "POST" }).catch(() => {});
  };

  $("btn-notif-history").addEventListener("click", () => {
    markInboxRead();
    renderNotificationModal();
    backdrop.classList.add("is-open");
    $("btn-close-notif-modal").focus();
  });

  $("btn-close-notif-modal").addEventListener("click", closeModal);
  $("btn-mark-notif-read").addEventListener("click", markInboxRead);
  backdrop.addEventListener("click", (ev) => {
    if (ev.target === backdrop) closeModal();
  });
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && backdrop.classList.contains("is-open")) {
      closeModal();
    }
  });
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) {
      refreshAll();
    }
    scheduleNextPoll();
  });

  $("btn-scan-clusters").addEventListener("click", async () => {
    $("btn-scan-clusters").disabled = true;
    setClusterStatus("Memindai kandidat dari database…", "working");
    try {
      const res = await api("/api/clusters/scan", {
        method: "POST",
        body: JSON.stringify({ limit: 30 }),
      });
      setClusterStatus(`${res.scanned || 0} domain selesai dipindai.`, "success");
      renderClusterList(res.clusters || []);
    } catch (err) {
      setClusterStatus(`Gagal scan: ${err.message}`, "error");
    } finally {
      $("btn-scan-clusters").disabled = false;
    }
  });

  $("btn-import-clusters").addEventListener("click", () => $("cluster-import-file").click());
  $("cluster-import-file").addEventListener("change", async (event) => {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    if (file.size > 9 * 1024 * 1024) {
      setClusterStatus("File terlalu besar. Batas ukuran 9 MiB.", "error");
      return;
    }
    $("btn-import-clusters").disabled = true;
    setClusterStatus(`Membaca ${file.name}…`, "working");
    try {
      const contentB64 = await readFileAsBase64(file);
      const result = await api("/api/clusters/import", {
        method: "POST",
        body: JSON.stringify({ filename: file.name, content_b64: contentB64 }),
      });
      setClusterStatus(`${result.cluster_count || 0} klaster tersimpan di database. Daftar import sebelumnya diganti.`, "success");
      await loadClusters();
    } catch (err) {
      setClusterStatus(`Gagal import: ${err.message}`, "error");
    } finally {
      $("btn-import-clusters").disabled = false;
    }
  });

  $("btn-reset-imported-clusters").addEventListener("click", async () => {
    $("btn-reset-imported-clusters").disabled = true;
    try {
      const result = await api("/api/clusters/import", { method: "DELETE" });
      state.activeImportedCluster = null;
      setClusterStatus(`${result.cleared_clusters || 0} klaster import dihapus dari database.`, "success");
      await loadClusters();
    } catch (err) {
      setClusterStatus(`Gagal menghapus import: ${err.message}`, "error");
    } finally {
      $("btn-reset-imported-clusters").disabled = false;
    }
  });

  $("btn-refresh-dossiers").addEventListener("click", () => {
    loadSavedDossiers();
    loadQuotaAndCatalog();
  });

  $("btn-add-abuse-ticket").addEventListener("click", () => {
    addAbuseTicketRow();
    renderPreflightGuard();
  });
  $("abuse-ticket-list").addEventListener("input", (event) => {
    if (event.target?.dataset?.ticketField === "tujuan") event.target.dataset.autoFilled = "false";
    renderPreflightGuard();
  });
  $("abuse-ticket-list").addEventListener("change", renderPreflightGuard);
  addAbuseTicketRow({ jalur: "Abuse registrar" });

  $("btn-investigate-domain").addEventListener("click", () => {
    const dom = $("dossier-domain-input").value.trim();
    if (dom) runInvestigation(dom);
  });

  $("investigation-test-mode").addEventListener("change", renderPreflightGuard);
  $("dossier-domain-input").addEventListener("input", () => {
    const currentSeed = state.currentInvestigation?.seed_domain || "";
    const typedSeed = $("dossier-domain-input").value.trim().toLowerCase();
    if (currentSeed && typedSeed !== currentSeed.toLowerCase()) {
      state.currentInvestigation = null;
      $("dossier-summary-override").value = "";
      $("dossier-category-select").value = "judol";
      const autoDestination = $("abuse-ticket-list [data-ticket-field='tujuan'][data-auto-filled='true']");
      if (autoDestination) autoDestination.value = "";
      $("dossier-inv-summary").textContent = "Domain berubah. Jalankan Investigasi untuk memperbarui bukti.";
    }
    if (state.activeImportedCluster && !state.activeImportedCluster.domains?.includes(typedSeed)) {
      state.activeImportedCluster = null;
    }
    renderPreflightGuard();
  });
  for (const shotId of ["shot-main", "shot-deposit", "shot-link-alt", "shot-abuse"]) {
    $(shotId).addEventListener("change", () => {
      renderFileSelection($(shotId), $(`shot-hint-${shotId.replace("shot-", "")}`));
      renderPreflightGuard();
    });
  }
  $("dossier-revision-target").addEventListener("change", () => {
    void applySelectedRevisionTarget();
    renderPreflightGuard();
  });

  $("btn-build-dossier").addEventListener("click", buildDossierPackage);

  $("btn-mark-submitted").addEventListener("click", async () => {
    if (!state.lastBuiltSubmissionId) return;
    const res = await api(`/api/dossier/${encodeURIComponent(state.lastBuiltSubmissionId)}/mark-submitted`, {
      method: "POST",
    });
    updateQuotaUI(res.quota);
    $("dossier-build-status").textContent = `Submission ${state.lastBuiltSubmissionId} ditandai terkirim; jeda 5 menit berjalan.`;
    loadSavedDossiers();
    loadQuotaAndCatalog();
  });
}

function readFileAsDataUrl(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result || ""));
    reader.onerror = () => reject(new Error("Gagal membaca file gambar"));
    reader.readAsDataURL(file);
  });
}

function makeEvidenceId() {
  if (globalThis.crypto?.randomUUID) return globalThis.crypto.randomUUID().replace(/-/g, "");
  return `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 10)}`;
}

function renderFileSelection(input, hint) {
  if (!input || !hint) return;
  const files = Array.from(input.files || []);
  const savedText = hint.dataset.savedText || "";
  const selectedText = files.length
    ? `Dipilih ${files.length}: ${files.map((file) => `${file.name} (${Math.ceil(file.size / 1024)} KB)`).join(", ")}`
    : "";
  const message = [savedText, selectedText].filter(Boolean).join(" | ");
  hint.hidden = !message;
  hint.textContent = message;
}

function getAbuseTicketRows() {
  return Array.from(document.querySelectorAll(".abuse-ticket-card")).map((card) => {
    const field = (name) => card.querySelector(`[data-ticket-field="${name}"]`)?.value.trim() || "";
    return {
      ticket_id: card.dataset.ticketId,
      jalur: field("jalur"),
      tujuan: field("tujuan"),
      ref_id: field("ref_id"),
      status: field("status") || "Terkirim",
      outcome: field("outcome"),
      evidenceFiles: Array.from(card.querySelector('[data-ticket-evidence="true"]')?.files || []),
    };
  });
}

function getAbuseRouteKey(route) {
  const normalized = route.toLowerCase().replace(/[/-]+/g, " ").trim().replace(/\s+/g, " ");
  const tokens = normalized.split(" ");
  if (normalized.includes("komdigi") || normalized.includes("trustpositif")) return "regulator";
  if (normalized.includes("registrar") || normalized.includes("domain")) return "registrar";
  if (normalized.includes("hosting") || tokens.includes("host")) return "hosting";
  if (["cdn", "waf", "cloudflare"].some((part) => normalized.includes(part))) return "cdn";
  if (["payment", "gateway"].some((part) => normalized.includes(part)) || tokens.includes("pg")) return "payment";
  if (["ads", "iklan", "platform", "store"].some((part) => normalized.includes(part))) return "platform";
  return normalized;
}

function getEvidenceFiles() {
  const slots = [
    ["main", "shot-main"],
    ["deposit", "shot-deposit"],
    ["link_alt", "shot-link-alt"],
    ["abuse", "shot-abuse"],
  ];
  const uploads = [];
  for (const [slot, inputId] of slots) {
    for (const file of Array.from($(inputId)?.files || [])) uploads.push({ slot, file });
  }
  for (const ticket of getAbuseTicketRows()) {
    for (const file of ticket.evidenceFiles) {
      uploads.push({ slot: `abuse_ticket_${ticket.ticket_id}`, file });
    }
  }
  return uploads;
}

function getEvidenceFileErrors() {
  const uploads = getEvidenceFiles();
  if (getAbuseTicketRows().length > 20) return ["Maksimal 20 tiket abuse/aduan per dossier."];
  const supported = new Set(["image/png", "image/jpeg", "image/webp"]);
  const maxFileBytes = 8 * 1024 * 1024;
  const maxTotalBytes = 20 * 1024 * 1024;
  if (uploads.length > 20) return ["Maksimal 20 file bukti per dossier."];
  if (uploads.some(({ file }) => !supported.has(file.type))) {
    return ["Format bukti harus PNG, JPEG, atau WebP."];
  }
  if (uploads.some(({ file }) => file.size > maxFileBytes)) {
    return ["Ukuran setiap gambar bukti maksimal 8 MB."];
  }
  if (uploads.reduce((sum, { file }) => sum + file.size, 0) > maxTotalBytes) {
    return ["Total gambar bukti yang baru dipilih maksimal 20 MB."];
  }
  return [];
}

function addAbuseTicketRow(ticket = {}, savedSlots = [], preserveExisting = false) {
  const box = $("abuse-ticket-list");
  if (!box) return;
  const ticketId = String(ticket.ticket_id || makeEvidenceId()).replace(/[^a-zA-Z0-9_-]/g, "") || makeEvidenceId();
  const card = document.createElement("div");
  card.className = "abuse-ticket-card";
  card.dataset.ticketId = ticketId;

  const addField = (labelText, fieldName, value, placeholder = "") => {
    const wrap = document.createElement("div");
    const label = document.createElement("label");
    label.className = "field-label";
    label.textContent = labelText;
    const input = document.createElement("input");
    input.type = "text";
    input.dataset.ticketField = fieldName;
    input.value = String(value || "");
    input.placeholder = placeholder;
    label.htmlFor = `ticket-${ticketId}-${fieldName}`;
    input.id = label.htmlFor;
    wrap.append(label, input);
    card.appendChild(wrap);
  };

  addField("Jalur abuse", "jalur", ticket.jalur || "", "Contoh: Abuse registrar / Abuse hosting");
  addField("Tujuan (email / portal)", "tujuan", ticket.tujuan || "", "abuse@provider.example");
  addField("Nomor tiket / aduan", "ref_id", ticket.ref_id || "", "Nomor asli dari provider");

  const statusWrap = document.createElement("div");
  const statusLabel = document.createElement("label");
  statusLabel.className = "field-label";
  statusLabel.textContent = "Status terakhir";
  statusLabel.htmlFor = `ticket-${ticketId}-status`;
  const status = document.createElement("select");
  status.id = statusLabel.htmlFor;
  status.dataset.ticketField = "status";
  const statuses = ["Terkirim", "Dibalas", "Ditindaklanjuti", "Selesai"];
  const currentStatus = String(ticket.status || "Terkirim");
  if (!statuses.includes(currentStatus)) statuses.unshift(currentStatus);
  for (const value of statuses) {
    const option = document.createElement("option");
    option.value = value;
    option.textContent = value;
    option.selected = value === currentStatus;
    status.appendChild(option);
  }
  statusWrap.append(statusLabel, status);
  card.appendChild(statusWrap);

  const outcomeWrap = document.createElement("div");
  const outcomeLabel = document.createElement("label");
  outcomeLabel.className = "field-label";
  outcomeLabel.textContent = "Hasil tindakan (jika terverifikasi)";
  outcomeLabel.htmlFor = `ticket-${ticketId}-outcome`;
  const outcome = document.createElement("select");
  outcome.id = outcomeLabel.htmlFor;
  outcome.dataset.ticketField = "outcome";
  const outcomes = [
    ["", "Belum ada tindakan terverifikasi"],
    ["ad_action", "Iklan dicabut / app dihapus / PG disuspend"],
    ["nxdomain", "Domain NXDOMAIN / 5xx permanen setelah tindakan"],
    ["block", "Blokir terverifikasi dari jejaring Indonesia"],
  ];
  for (const [value, text] of outcomes) {
    const option = document.createElement("option");
    option.value = value;
    option.textContent = text;
    option.selected = value === String(ticket.outcome || "");
    outcome.appendChild(option);
  }
  outcomeWrap.append(outcomeLabel, outcome);
  card.appendChild(outcomeWrap);

  const evidenceWrap = document.createElement("div");
  evidenceWrap.className = "ticket-evidence";
  const evidenceLabel = document.createElement("label");
  evidenceLabel.className = "field-label";
  evidenceLabel.textContent = "Bukti untuk tiket ini (boleh pilih beberapa gambar)";
  const evidenceInput = document.createElement("input");
  evidenceInput.type = "file";
  evidenceInput.accept = "image/png,image/jpeg,image/webp";
  evidenceInput.multiple = true;
  evidenceInput.dataset.ticketEvidence = "true";
  evidenceInput.dataset.ticketId = ticketId;
  evidenceLabel.htmlFor = `ticket-${ticketId}-evidence`;
  evidenceInput.id = evidenceLabel.htmlFor;
  const preview = document.createElement("div");
  preview.className = "ticket-evidence-preview";
  const existingCount = savedSlots.filter((slot) => slot.startsWith(`abuse_ticket_${ticketId}__`)).length;
  if (existingCount) {
    const saved = document.createElement("span");
    saved.textContent = `${existingCount} bukti tersimpan dan akan terbawa ke revisi`;
    preview.appendChild(saved);
  }
  evidenceInput.addEventListener("change", () => {
    for (const child of Array.from(preview.querySelectorAll("img"))) {
      URL.revokeObjectURL(child.src);
      child.remove();
    }
    const files = Array.from(evidenceInput.files || []);
    for (const file of files) {
      const img = document.createElement("img");
      img.alt = file.name;
      img.src = URL.createObjectURL(file);
      preview.appendChild(img);
    }
    const details = document.createElement("span");
    details.textContent = files.length
      ? files.map((file) => `${file.name} (${Math.ceil(file.size / 1024)} KB)`).join(", ")
      : "";
    preview.appendChild(details);
    renderPreflightGuard();
  });
  evidenceWrap.append(evidenceLabel, evidenceInput, preview);
  card.appendChild(evidenceWrap);

  const remove = document.createElement("button");
  remove.type = "button";
  remove.className = "btn-subtle btn-xs";
  remove.textContent = preserveExisting ? "Bukti lama dipertahankan" : "Hapus jalur";
  remove.disabled = preserveExisting;
  remove.title = preserveExisting ? "Tiket lama dipertahankan pada revisi." : "";
  remove.addEventListener("click", () => {
    for (const img of Array.from(card.querySelectorAll("img"))) URL.revokeObjectURL(img.src);
    card.remove();
    if (!box.children.length) addAbuseTicketRow();
    renderPreflightGuard();
  });
  card.appendChild(remove);
  box.appendChild(card);
}

function renderAbuseTicketRows(tickets = [], savedSlots = [], preserveExisting = false) {
  const box = $("abuse-ticket-list");
  if (!box) return;
  for (const img of Array.from(box.querySelectorAll("img"))) URL.revokeObjectURL(img.src);
  box.textContent = "";
  if (!tickets.length) {
    addAbuseTicketRow({ jalur: "Abuse registrar" }, savedSlots);
    return;
  }
  tickets.forEach((ticket, index) => {
    addAbuseTicketRow({ ...ticket, ticket_id: ticket.ticket_id || `legacy_${index + 1}` }, savedSlots, preserveExisting);
  });
}

function updatePointsEstimate() {
  const checked = Array.from(
    document.querySelectorAll('#dossier-claims-checklist input[type="checkbox"]:checked')
  ).map((el) => el.value);
  const catalogMap = new Map(state.itemCatalog.map((item) => [item.code, item]));
  const nonAct = checked.filter((c) => !c.startsWith("ACT_"));
  const act = checked.filter((c) => c.startsWith("ACT_"));
  let raw = nonAct.reduce((sum, c) => sum + (catalogMap.get(c)?.points || 0), 0);
  if (act.length) {
    raw += Math.max(...act.map((c) => catalogMap.get(c)?.points || 0));
  }
  const capped = Math.min(20, raw);
  $("dossier-points-badge").textContent = `Estimasi: ${capped}/20 poin (mentah ${raw})`;
  renderPreflightGuard();
}

function getSelectedRevisionEntry() {
  const subId = $("dossier-revision-target").value.trim();
  if (!subId) return null;
  return state.savedDossiers.find((d) => d.submission_id === subId) || null;
}

function updateSavedScreenshotHints(revEntry) {
  const slots = new Set(revEntry?.screenshot_slots || []);
  const hintMap = [
    ["main", "shot-hint-main"],
    ["deposit", "shot-hint-deposit"],
    ["link_alt", "shot-hint-link-alt"],
    ["abuse", "shot-hint-abuse"],
  ];
  for (const [slot, hintId] of hintMap) {
    const el = $(hintId);
    if (!el) continue;
    const count = Array.from(slots).filter((key) => key === slot || key.startsWith(`${slot}__`)).length;
    el.dataset.savedText = count ? `${count} bukti tersimpan dari v${revEntry.revision} (otomatis terbawa)` : "";
    renderFileSelection($(`shot-${slot === "link_alt" ? "link-alt" : slot}`), el);
  }
}

async function applySelectedRevisionTarget() {
  const rev = getSelectedRevisionEntry();
  const token = ++state.revisionLoadToken;
  state.currentInvestigation = null;
  state.revisionLoadError = "";
  state.revisionClaimsToApply = null;
  state.revisionLoadingId = rev?.submission_id || "";
  for (const inputId of ["shot-main", "shot-deposit", "shot-link-alt", "shot-abuse"]) {
    $(inputId).value = "";
  }
  updateSavedScreenshotHints(rev);
  if (!rev) {
    state.revisionLoadingId = "";
    state.revisionClaimsToApply = null;
    $("dossier-domain-input").value = "";
    $("dossier-inv-summary").textContent = "Masukkan seed domain dan jalankan Investigasi untuk membuat dossier baru.";
    $("dossier-category-select").value = "judol";
    $("dossier-summary-override").value = "";
    $("dossier-non-claimed").value = "";
    renderAbuseTicketRows([]);
    for (const chk of document.querySelectorAll('#dossier-claims-checklist input[type="checkbox"]')) chk.checked = false;
    updatePointsEstimate();
    return;
  }

  $("dossier-domain-input").value = rev.seed_domain || "";
  $("dossier-category-select").value = rev.category_claim || "judol";
  $("dossier-summary-override").value = rev.summary_override || "";
  $("dossier-non-claimed").value = rev.non_claimed_notes || "";
  $("dossier-inv-summary").textContent = `Memuat data tersimpan untuk revisi ${rev.submission_id}...`;
  renderAbuseTicketRows(rev.abuse_tickets || [], rev.screenshot_slots || [], true);
  updatePointsEstimate();
  try {
    const details = await api(`/api/dossier/${encodeURIComponent(rev.submission_id)}/revision`);
    if (token !== state.revisionLoadToken || $("dossier-revision-target").value !== rev.submission_id) return;
    Object.assign(rev, details);
    state.currentInvestigation = details.investigation || null;
    $("dossier-domain-input").value = details.seed_domain || rev.seed_domain || "";
    $("dossier-category-select").value = details.category_claim || rev.category_claim || "judol";
    $("dossier-summary-override").value = details.summary_override || "";
    $("dossier-non-claimed").value = details.non_claimed_notes || "";
    $("dossier-inv-summary").textContent =
      `Revisi ${rev.submission_id} | observasi: ${details.found_at || "tidak tercatat"} | investigasi lama dipulihkan; bukti tersimpan tetap dibawa.`;
    const oldCodes = new Set(details.claims_codes || []);
    const claimInputs = document.querySelectorAll('#dossier-claims-checklist input[type="checkbox"]');
    if (claimInputs.length) {
      for (const chk of claimInputs) chk.checked = oldCodes.has(chk.value);
      state.revisionClaimsToApply = null;
    } else {
      state.revisionClaimsToApply = oldCodes;
    }
    renderAbuseTicketRows(details.abuse_tickets || [], details.screenshot_slots || [], true);
    updateSavedScreenshotHints(details);
    updatePointsEstimate();
  } catch (err) {
    if (token !== state.revisionLoadToken) return;
    state.revisionLoadError = err.message || "Gagal memuat data revisi.";
    $("dossier-inv-summary").textContent = `Gagal memuat revisi ${rev.submission_id}: ${state.revisionLoadError}`;
  } finally {
    if (token === state.revisionLoadToken) {
      state.revisionLoadingId = "";
      renderPreflightGuard();
    }
  }
}

function renderEnvBanner() {
  const banner = $("dossier-env-banner");
  if (!banner) return;
  const eg = state.envGuard;
  if (!eg) {
    banner.hidden = true;
    return;
  }
  const notes = [];
  if (!eg.netra_configured) {
    notes.push("NETRA_API_KEY belum diisi di .env (wajib aktif saat lomba agar ai_used valid).");
  }
  if (!eg.contact_ready) {
    notes.push("HUNTER_TEAM_CONTACT pada konfigurasi server kosong atau default; pastikan .env yang benar dimuat lalu restart server.");
  }
  if (eg.draft_unsubmitted_count > 0) {
    notes.push(`${eg.draft_unsubmitted_count} dossier masih berstatus Draft (jangan lupa tandai submit setelah upload ke portal).`);
  }
  if (!notes.length) {
    banner.hidden = true;
    banner.textContent = "";
    return;
  }
  banner.hidden = false;
  banner.textContent = `Pengingat tim: ${notes.join(" | ")}`;
}

function renderPreflightGuard() {
  const panel = $("dossier-preflight-panel");
  const buildBtn = $("btn-build-dossier");
  if (!panel || !buildBtn) return;

  const seedRaw = ($("dossier-domain-input").value || state.currentInvestigation?.seed_domain || "").trim().toLowerCase();
  const checkedCodes = Array.from(
    document.querySelectorAll('#dossier-claims-checklist input[type="checkbox"]:checked')
  ).map((el) => el.value);
  const selectedSet = new Set(checkedCodes);
  const catalogMap = new Map(state.itemCatalog.map((item) => [item.code, item]));
  const actCodes = checkedCodes.filter((c) => c.startsWith("ACT_"));
  const rev = getSelectedRevisionEntry();
  const revSlots = new Set(rev?.screenshot_slots || []);
  const hasShot = (slot, inputId) =>
    Boolean($(inputId)?.files?.length) ||
    Array.from(revSlots).some((key) => key === slot || key.startsWith(`${slot}__`));
  const tickets = getAbuseTicketRows();
  const hasTicketEvidence = (ticket) => {
    const root = `abuse_ticket_${ticket.ticket_id}__`;
    return (
      ticket.evidenceFiles.length > 0 ||
      Array.from(revSlots).some((key) => key.startsWith(root)) ||
      (ticket.ticket_id.startsWith("legacy_") && (revSlots.has("abuse") || Array.from(revSlots).some((key) => key.startsWith("abuse__"))))
    );
  };
  const referencedTickets = tickets.filter((ticket) => ticket.jalur && ticket.ref_id);
  const ticketHasOutcome = (outcome) =>
    referencedTickets.some((ticket) =>
      ticket.outcome === outcome &&
      ["ditindaklanjuti", "selesai"].includes(ticket.status.toLowerCase()) &&
      hasTicketEvidence(ticket)
    );

  const blockers = [];
  const warnings = [];

  if (rev && (state.revisionLoadingId === rev.submission_id || !state.currentInvestigation)) {
    blockers.push({
      text: state.revisionLoadError
        ? `Data revisi belum termuat (${state.revisionLoadError}); pilih ulang revisi atau jalankan Investigasi manual.`
        : "Sedang memulihkan data revisi tersimpan; tunggu sampai selesai sebelum build.",
    });
  }
  if ($("investigation-test-mode").checked || state.currentInvestigation?.persist_db === false) {
    blockers.push({ text: "Hasil Mode Uji bersifat read-only dan tidak dapat disimpan sebagai dossier." });
  }
  if (!seedRaw || !seedRaw.includes(".") || /\s/.test(seedRaw)) {
    blockers.push({ text: "Seed domain kosong atau belum valid (contoh: contoh-slot123.xyz)." });
  }
  if (!checkedCodes.length) {
    blockers.push({ text: "Pilih minimal 1 item_code pada checklist Lampiran A." });
  }
  const hasAutoClaim = checkedCodes.some((code) => catalogMap.get(code)?.verif_class === "AUTO");
  const hasBaseClaim = checkedCodes.some((code) => {
    const points = Number(catalogMap.get(code)?.points || 0);
    return points >= 1 && points <= 4;
  });
  if (checkedCodes.some((code) => catalogMap.get(code)?.verif_class === "JURI") && !hasAutoClaim) {
    blockers.push({ text: "Klaim kelas JURI memerlukan minimal satu item AUTO." });
  }
  if (checkedCodes.some((code) => Number(catalogMap.get(code)?.points || 0) === 5) && !hasBaseClaim) {
    blockers.push({ text: "Klaim 5 poin memerlukan minimal satu klaim valid bernilai 1–4 poin." });
  }
  for (const message of getEvidenceFileErrors()) blockers.push({ text: message });
  if (actCodes.length && !referencedTickets.length) {
    blockers.push({ text: `Klaim ${actCodes.join(", ")} membutuhkan jalur dan nomor tiket/aduan asli.` });
  }
  if (actCodes.includes("ACT_TICKET") && !referencedTickets.some(hasTicketEvidence)) {
    blockers.push({ text: "ACT_TICKET membutuhkan bukti pengiriman yang terhubung ke tiket." });
  }
  if (actCodes.includes("ACT_ADUAN") && !referencedTickets.some((ticket) =>
    /komdigi|trustpositif/i.test(ticket.jalur) && hasTicketEvidence(ticket)
  )) {
    blockers.push({ text: "ACT_ADUAN membutuhkan tiket Komdigi/TrustPositif dan bukti pengirimannya." });
  }
  if (actCodes.includes("ACT_ACK") && !referencedTickets.some((ticket) =>
    ticket.status.toLowerCase() === "dibalas" && hasTicketEvidence(ticket)
  )) {
    blockers.push({ text: "ACT_ACK membutuhkan status Dibalas dan bukti balasan resmi pada tiket." });
  }
  if (actCodes.includes("ACT_AD") && !ticketHasOutcome("ad_action")) {
    blockers.push({ text: "ACT_AD membutuhkan tindakan iklan/app/payment yang terverifikasi dan bukti terkait." });
  }
  if (actCodes.includes("ACT_NXDOMAIN") && !ticketHasOutcome("nxdomain")) {
    blockers.push({ text: "ACT_NXDOMAIN membutuhkan bukti NXDOMAIN atau 5xx permanen setelah tindakan." });
  }
  if (actCodes.includes("ACT_BLOCK") && !ticketHasOutcome("block")) {
    blockers.push({ text: "ACT_BLOCK membutuhkan bukti blokir dari jejaring Indonesia." });
  }
  if (actCodes.includes("ACT_MULTIRAIL")) {
    const activeRoutes = new Set(
      referencedTickets
        .filter((ticket) => ticket.status.toLowerCase() !== "selesai" && hasTicketEvidence(ticket))
        .map((ticket) => getAbuseRouteKey(ticket.jalur))
    );
    if (activeRoutes.size < 2) {
      blockers.push({ text: "ACT_MULTIRAIL membutuhkan minimal dua jalur berbeda yang masih aktif, masing-masing dengan ref_id dan bukti." });
    }
  }
  if (actCodes.includes("ACT_FULL")) {
    const clusterCount = Number(state.currentInvestigation?.cluster?.total_domains || rev?.cluster_total_domains || 0);
    const takedowns = referencedTickets.filter((ticket) =>
      ticket.outcome === "ad_action" &&
      ["ditindaklanjuti", "selesai"].includes(ticket.status.toLowerCase()) &&
      hasTicketEvidence(ticket)
    ).length;
    const hasPayment = Boolean(state.currentInvestigation?.payment_candidates?.length || rev?.has_payment_evidence) ||
      checkedCodes.some((code) => code.startsWith("PAY_"));
    if (clusterCount < 10 || !hasPayment || takedowns < 2) {
      blockers.push({ text: "ACT_FULL membutuhkan klaster >=10 domain, bukti jalur pembayaran, dan minimal dua takedown terverifikasi." });
    }
  }
  if (rev) {
    if (rev.submitted_at && rev.revision + 1 > 6) {
      blockers.push({ text: "Batas maksimal 5 revisi bukti per submission telah tercapai." });
    }
    const prevCodes = rev.claims_codes || [];
    const missingNonAct = prevCodes.filter((c) => !c.startsWith("ACT_") && !selectedSet.has(c));
    const catalogPts = new Map(state.itemCatalog.map((it) => [it.code, Number(it.points || 0)]));
    const prevActMax = Math.max(
      -1,
      ...prevCodes.filter((c) => c.startsWith("ACT_")).map((c) => catalogPts.get(c) ?? 0)
    );
    const currActMax = Math.max(-1, ...actCodes.map((c) => catalogPts.get(c) ?? 0));
    if (missingNonAct.length || (prevActMax >= 0 && currActMax < prevActMax)) {
      blockers.push({
        text: "Revisi dilarang menghapus bukti versi sebelumnya.",
        actionLabel: "Pulihkan klaim lama",
        onAction: () => {
          for (const chk of document.querySelectorAll('#dossier-claims-checklist input[type="checkbox"]')) {
            if (prevCodes.includes(chk.value)) chk.checked = true;
          }
          updatePointsEstimate();
        },
      });
    }
  }

  if (selectedSet.has("EVID_BASIC") && !hasShot("main", "shot-main")) {
    blockers.push({ text: "EVID_BASIC membutuhkan screenshot utama yang menampilkan URL dan waktu." });
  }
  const foundAt = state.currentInvestigation?.found_at || rev?.found_at || "";
  if (!foundAt) {
    blockers.push({ text: "found_at wajib berisi waktu observasi ISO 8601 dengan zona waktu." });
  } else if (!/(Z|[+-]\d{2}:\d{2})$/i.test(foundAt)) {
    blockers.push({ text: "found_at harus menyertakan zona waktu, misalnya +07:00." });
  }
  const payCodes = checkedCodes.filter((c) => c.startsWith("PAY_"));
  const hasAutoPay = Boolean(state.currentInvestigation?.payment_candidates?.length || rev?.has_payment_evidence);
  if (payCodes.length && !hasShot("deposit", "shot-deposit") && !hasAutoPay) {
    blockers.push({ text: `${payCodes.join(", ")} membutuhkan Screenshot Deposit atau ekstraksi rekening otomatis.` });
  }
  const cls = state.currentInvestigation?.cluster;
  const clusterCount = Number(cls?.total_domains || rev?.cluster_total_domains || 0);
  if ((selectedSet.has("KLASTER_SIG2") || selectedSet.has("KLASTER_3")) && !cls?.has_two_independent_classes && !rev?.has_two_signal_classes) {
    blockers.push({ text: "KLASTER_SIG2/KLASTER_3 membutuhkan minimal dua kelas sinyal independen." });
  }
  if (selectedSet.has("KLASTER_3") && clusterCount < 3) {
    blockers.push({ text: `KLASTER_3 membutuhkan minimal 3 domain terverifikasi; saat ini ${clusterCount}.` });
  }
  if (selectedSet.has("KLASTER_10") && clusterCount < 10) {
    blockers.push({ text: `KLASTER_10 membutuhkan minimal 10 domain terverifikasi; saat ini ${clusterCount}.` });
  }
  const mirrorCount = state.currentInvestigation?.mirror_links?.length || rev?.mirror_count || 0;
  if (selectedSet.has("LINK_ALT") && mirrorCount < 2) {
    blockers.push({ text: `LINK_ALT membutuhkan minimal dua mirror/link alternatif terdeteksi; saat ini ${mirrorCount}.` });
  }
  if (foundAt && /(Z|[+-]\d{2}:\d{2})$/i.test(foundAt)) {
    const dtMs = Date.parse(foundAt);
    if (Number.isNaN(dtMs)) {
      blockers.push({ text: "found_at bukan timestamp ISO 8601 yang valid." });
    } else {
      const ageH = (Date.now() - dtMs) / 3600000;
      if (ageH < 0) {
        blockers.push({ text: "found_at tidak boleh berada di masa depan." });
      } else if (ageH > 24) {
        blockers.push({ text: `found_at berumur ${ageH.toFixed(1)} jam; batas submit adalah 24 jam. Jalankan Investigasi ulang.` });
      } else if (ageH >= 18) {
        warnings.push({ text: `found_at akan melewati batas 24 jam dalam ${(24 - ageH).toFixed(1)} jam.` });
      }
    }
  }
  if (!rev && seedRaw) {
    const cleanSeed = seedRaw.replace(/^https?:\/\//, "").replace(/^www\./, "").split("/")[0];
    const currClsKey =
      state.currentInvestigation?.imported_cluster?.cluster_key ||
      state.currentInvestigation?.cluster?.cluster_key ||
      "";
    const conflict = state.savedDossiers.find(
      (d) =>
        d.seed_domain.toLowerCase() === cleanSeed ||
        (currClsKey && d.cluster_key && d.cluster_key === currClsKey)
    );
    if (conflict) {
      warnings.push({
        text: `Domain/klaster sudah ada di ${conflict.submission_id} (buat baru berisiko kredit 0,1x).`,
        actionLabel: `Pindah ke Revisi ${conflict.submission_id}`,
        onAction: () => {
          $("dossier-revision-target").value = conflict.submission_id;
          void applySelectedRevisionTarget();
          renderPreflightGuard();
        },
      });
    }
  }

  panel.textContent = "";
  panel.classList.remove("is-blocker", "is-warning", "is-ok");

  const appendRow = (rowObj, levelClass, prefix) => {
    const row = document.createElement("div");
    row.className = `preflight-row ${levelClass}`;
    const span = document.createElement("span");
    span.textContent = `${prefix} ${rowObj.text}`;
    row.appendChild(span);
    if (rowObj.actionLabel && typeof rowObj.onAction === "function") {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn-subtle btn-xs";
      btn.textContent = rowObj.actionLabel;
      btn.addEventListener("click", rowObj.onAction);
      row.appendChild(btn);
    }
    panel.appendChild(row);
  };

  if (blockers.length) {
    panel.hidden = false;
    panel.classList.add("is-blocker");
    blockers.forEach((b) => appendRow(b, "is-blocker", "[BLOKIR]"));
    warnings.forEach((w) => appendRow(w, "is-warning", "[PERINGATAN]"));
    buildBtn.disabled = true;
    return;
  }

  buildBtn.disabled = false;
  if (warnings.length) {
    panel.hidden = false;
    panel.classList.add("is-warning");
    warnings.forEach((w) => appendRow(w, "is-warning", "[PERINGATAN]"));
    return;
  }

  panel.hidden = false;
  panel.classList.add("is-ok");
  appendRow({ text: "Pre-flight siap: syarat utama Lampiran C & skema klaim terpenuhi." }, "is-ok", "[SIAP]");
}

function renderClaimsChecklist(suggestedCodes = [], preserveCurrent = false) {
  const box = $("dossier-claims-checklist");
  const previous = preserveCurrent && state.claimsChecklistInitialized
    ? new Set(Array.from(box.querySelectorAll('input[type="checkbox"]:checked')).map((el) => el.value))
    : null;
  const revisionCodes = state.revisionClaimsToApply;
  state.revisionClaimsToApply = null;
  box.textContent = "";
  const suggested = new Set(suggestedCodes);
  for (const item of state.itemCatalog) {
    const lbl = document.createElement("label");
    lbl.className = "claim-chk-label";
    lbl.title = item.label;
    const chk = document.createElement("input");
    chk.type = "checkbox";
    chk.value = item.code;
    chk.checked = revisionCodes
      ? revisionCodes.has(item.code)
      : previous
        ? previous.has(item.code)
        : suggested.has(item.code);
    chk.addEventListener("change", updatePointsEstimate);
    const txt = document.createElement("span");
    txt.textContent = `${item.code} (${item.points}p · ${item.verif_class})`;
    lbl.appendChild(chk);
    lbl.appendChild(txt);
    box.appendChild(lbl);
  }
  state.claimsChecklistInitialized = true;
  updatePointsEstimate();
}

function renderClusterList(items) {
  const box = $("cluster-list");
  box.textContent = "";
  const importedItems = items.filter((item) => item.source === "imported");
  $("btn-reset-imported-clusters").hidden = importedItems.length === 0;
  if (!items.length) {
    const empty = document.createElement("div");
    empty.className = "submeta";
    empty.textContent = "Belum ada klaster terindeks. Klik Scan klaster.";
    box.appendChild(empty);
    return;
  }
  for (const c of items) {
    const row = document.createElement("div");
    row.className = "cluster-item";
    if (c.source === "imported") row.classList.add("is-imported");
    const meta = document.createElement("div");
    meta.className = "cluster-item-meta";
    if (c.source === "imported") {
      const badge = document.createElement("span");
      badge.className = "cluster-origin-badge";
      badge.textContent = "File import · tersimpan di DB";
      meta.appendChild(badge);
    }
    const title = document.createElement("div");
    title.className = "cluster-item-title";
    title.textContent = c.source === "imported"
      ? `${c.brand || c.label} (${c.domain_count} domain)`
      : `${c.seed_domain} (${c.domain_count} domain)`;
    const sub = document.createElement("div");
    sub.className = "cluster-item-sub";
    sub.textContent = c.source === "imported"
      ? `Sheet ${c.sheet_name} · seed ${c.seed_domain}`
      : `${c.label} | kelas: ${(c.signal_classes || []).join(", ") || "-"}`;
    meta.appendChild(title);
    meta.appendChild(sub);

    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn-subtle btn-xs";
    const actions = document.createElement("div");
    actions.className = "cluster-item-actions";
    let domainSelect = null;
    if (c.source === "imported" && Array.isArray(c.domains)) {
      domainSelect = document.createElement("select");
      domainSelect.className = "cluster-member-select";
      domainSelect.setAttribute("aria-label", `Pilih domain anggota ${c.brand}`);
      for (const domain of c.domains) {
        const option = document.createElement("option");
        option.value = domain;
        option.textContent = domain;
        option.selected = domain === c.seed_domain;
        domainSelect.appendChild(option);
      }
      btn.textContent = "Investigasi";
      btn.addEventListener("click", () => {
        const domain = domainSelect.value || c.seed_domain;
        state.activeImportedCluster = c;
        $("dossier-domain-input").value = domain;
        $("investigation-test-mode").checked = false;
        runInvestigation(domain, { clusterKey: c.cluster_key, newSubmission: true });
      });
      actions.appendChild(domainSelect);
    } else {
      btn.textContent = "Investigasi";
      btn.addEventListener("click", () => {
        $("dossier-domain-input").value = c.seed_domain;
        $("investigation-test-mode").checked = false;
        state.activeImportedCluster = null;
        runInvestigation(c.seed_domain, { newSubmission: true });
      });
    }
    actions.appendChild(btn);
    row.appendChild(meta);
    row.appendChild(actions);
    box.appendChild(row);
  }
}

function setClusterStatus(message, tone = "") {
  const status = $("cluster-scan-status");
  status.textContent = message;
  status.dataset.tone = tone;
}

async function runInvestigation(domain, { clusterKey = "", newSubmission = false } = {}) {
  state.revisionLoadToken += 1;
  state.revisionLoadingId = "";
  state.revisionLoadError = "";
  const revisionTarget = $("dossier-revision-target");
  if (newSubmission && revisionTarget.value) {
    revisionTarget.value = "";
    void applySelectedRevisionTarget();
    $("dossier-domain-input").value = domain;
  }
  $("btn-investigate-domain").disabled = true;
  if ($("investigation-test-mode").checked) {
    state.currentInvestigation = { persist_db: false };
    renderPreflightGuard();
  }
  $("dossier-inv-summary").textContent = `Menginvestigasi ${domain} (hanya domain yang dipilih)...`;
  try {
    const inv = await api("/api/dossier/investigate", {
      method: "POST",
      body: JSON.stringify({
        seed_domain: domain,
        persist_db: !$("investigation-test-mode").checked,
        cluster_key: clusterKey,
      }),
    });
    state.currentInvestigation = inv;
    $("dossier-category-select").value = inv.category_claim || "judol";
    const aiText = inv.ai_summary?.summary_id || "";
    if (aiText) $("dossier-summary-override").value = aiText;
    const firstDestination = document.querySelector("#abuse-ticket-list [data-ticket-field='tujuan']");
    if (inv.rdap?.abuse_email && firstDestination && (!firstDestination.value.trim() || firstDestination.dataset.autoFilled === "true")) {
      firstDestination.value = inv.rdap.abuse_email;
      firstDestination.dataset.autoFilled = "true";
    }
    const cls = inv.cluster || {};
    const scoreCodes = inv.estimated_valid_codes || inv.suggested_claims || [];
    $("dossier-inv-summary").textContent =
      `Selesai: HTTP ${inv.http_status} | IP ${inv.origin_ip || "-"} | mmh3 ${inv.favicon_mmh3 || 0} | ` +
      `Klaster ${cls.total_domains || 1} domain (${(cls.signal_classes || []).join(", ") || "-"}) | ` +
      `Skor ${inv.estimated_capped_points || 0}/20 poin (raw ${inv.estimated_raw_points || 0}) | ` +
      `Lolos: ${scoreCodes.join(", ") || "-"} | Abuse: ${inv.rdap?.abuse_email || "-"}` +
      (inv.imported_cluster
        ? ` | Import ${inv.imported_cluster.brand}: ${inv.imported_cluster.member_count} anggota; peer tidak diprobe`
        : "") +
      (inv.persist_db === false ? " | [Tanpa Tulis DB]" : "");
    renderClaimsChecklist(inv.suggested_claims || []);
    renderPreflightGuard();
  } catch (err) {
    $("dossier-inv-summary").textContent = `Gagal investigasi: ${err.message}`;
  } finally {
    $("btn-investigate-domain").disabled = false;
  }
}

function readFileAsBase64(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const result = String(reader.result || "");
      const comma = result.indexOf(",");
      if (comma < 0) reject(new Error("Format data file tidak valid"));
      else resolve(result.slice(comma + 1));
    };
    reader.onerror = () => reject(new Error("Gagal membaca file klaster"));
    reader.readAsDataURL(file);
  });
}

async function buildDossierPackage() {
  const seed = $("dossier-domain-input").value.trim() || state.currentInvestigation?.seed_domain || "";
  if (!seed) {
    $("dossier-build-status").textContent = "Isi seed domain atau jalankan Investigasi terlebih dahulu.";
    return;
  }
  const selectedCodes = Array.from(
    document.querySelectorAll('#dossier-claims-checklist input[type="checkbox"]:checked')
  ).map((el) => el.value);
  if (!selectedCodes.length) {
    $("dossier-build-status").textContent = "Pilih minimal 1 item_code pada checklist.";
    return;
  }

  $("btn-build-dossier").disabled = true;
  $("dossier-build-status").textContent = "Menyusun dossier.pdf (text layer) & claims.json...";
  try {
    const shots = {};
    for (const { slot, file } of getEvidenceFiles()) {
      shots[`${slot}__${makeEvidenceId()}`] = await readFileAsDataUrl(file);
    }
    const abuseTickets = getAbuseTicketRows()
      .filter((ticket) => ticket.ref_id || ticket.tujuan || ticket.evidenceFiles.length || ticket.outcome)
      .map(({ evidenceFiles, ...ticket }) => ticket);

    const payload = {
      submission_id: $("dossier-revision-target").value || "",
      seed_domain: seed,
      category_claim: $("dossier-category-select").value,
      selected_codes: selectedCodes,
      abuse_tickets: abuseTickets,
      screenshots_b64: shots,
      investigation: state.currentInvestigation || {},
      summary_override: $("dossier-summary-override").value.trim(),
      non_claimed_notes: $("dossier-non-claimed").value.trim(),
    };
    const res = await api("/api/dossier/build", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    state.lastBuiltSubmissionId = res.submission_id;
    $("link-download-claims").href = res.claims_url;
    $("link-download-claims").hidden = false;
    $("link-download-pdf").href = res.pdf_url;
    $("link-download-pdf").hidden = false;
    $("btn-mark-submitted").hidden = false;
    const kb = Math.max(1, Math.round((res.pdf_size_bytes || 0) / 1024));
    $("dossier-build-status").textContent =
      `${res.submission_id} (v${res.revision}) siap (${res.capped_points}/20 poin, PDF ${kb} KB). ` +
      `Cek cepat sebelum upload: buka PDF & pastikan text layer + evidence_page cocok, lalu klik "Tandai sudah submit".`;
    loadSavedDossiers();
    loadQuotaAndCatalog();
  } catch (err) {
    $("dossier-build-status").textContent = `Gagal build dossier: ${err.message}`;
  } finally {
    renderPreflightGuard();
  }
}

function updateQuotaUI(q) {
  if (!q) return;
  state.quotaStatus = q;
  const rem = Number(q.cooldown_remaining_s || 0);
  state.quotaCooldownUntil = rem > 0 ? Date.now() + rem * 1000 : 0;
  const bar = $("dossier-quota-bar");
  const renderClock = () => {
    const left = Math.max(0, Math.ceil((state.quotaCooldownUntil - Date.now()) / 1000));
    const cdText = left > 0 ? `${Math.floor(left / 60)}m ${String(left % 60).padStart(2, "0")}s` : "Siap";
    bar.textContent =
      `Klaster penuh: ${q.full_clusters_used || 0}/${q.max_full_clusters || 4} | ` +
      `Submit penuh: ${q.submitted_count || 0}/${q.max_full_submissions || 60} | Jeda: ${cdText}`;
    bar.classList.toggle("is-cooldown", left > 0);
    bar.classList.toggle("is-ready", left <= 0 && Number(q.submitted_count || 0) > 0);
    if (left <= 0 && state.quotaTimerId) {
      clearInterval(state.quotaTimerId);
      state.quotaTimerId = null;
      bar.textContent =
        `Klaster penuh: ${q.full_clusters_used || 0}/${q.max_full_clusters || 4} | ` +
        `Submit penuh: ${q.submitted_count || 0}/${q.max_full_submissions || 60} | Jeda 5m selesai - siap submit`;
    }
  };
  clearInterval(state.quotaTimerId);
  renderClock();
  if (rem > 0) {
    state.quotaTimerId = setInterval(renderClock, 1000);
  }
}

async function loadQuotaAndCatalog() {
  try {
    const data = await api("/api/dossiers/quota");
    state.itemCatalog = data.item_catalog || [];
    state.envGuard = data.env_guard || null;
    renderEnvBanner();
    renderClaimsChecklist(state.currentInvestigation?.suggested_claims || ["EVID_BASIC", "EVID_ACTIVE"], true);
    updateQuotaUI(data.quota);
  } catch (_) {}
}

async function loadClusters() {
  try {
    const data = await api("/api/clusters");
    renderClusterList(data.items || []);
  } catch (_) {}
}

async function loadSavedDossiers() {
  try {
    const data = await api("/api/dossiers");
    const items = data.items || [];
    state.savedDossiers = items;
    const box = $("saved-dossier-list");
    const sel = $("dossier-revision-target");
    const prevVal = sel.value;
    box.textContent = "";
    sel.textContent = "";
    const optNew = document.createElement("option");
    optNew.value = "";
    optNew.textContent = "Submission baru";
    sel.appendChild(optNew);

    if (!items.length) {
      const empty = document.createElement("div");
      empty.className = "submeta";
      empty.textContent = "Belum ada dossier tersimpan.";
      box.appendChild(empty);
      updateSavedScreenshotHints(null);
      renderPreflightGuard();
      return;
    }
    for (const d of items) {
      const opt = document.createElement("option");
      opt.value = d.submission_id;
      opt.textContent = `Revisi ${d.submission_id} (${d.seed_domain} · v${d.revision})`;
      sel.appendChild(opt);

      const row = document.createElement("div");
      row.className = "cluster-item";
      const meta = document.createElement("div");
      meta.className = "cluster-item-meta";
      const title = document.createElement("div");
      title.className = "cluster-item-title";
      title.textContent = `${d.submission_id} · ${d.seed_domain} (v${d.revision})`;
      const sub = document.createElement("div");
      sub.className = "cluster-item-sub";
      sub.textContent = `${d.capped_points}/20 poin · ${d.submitted_at ? "Terkirim" : "Draft"}`;
      meta.appendChild(title);
      meta.appendChild(sub);

      const actions = document.createElement("div");
      actions.className = "btn-group";
      const aJson = document.createElement("a");
      aJson.className = "btn btn-xs";
      aJson.href = d.claims_url;
      aJson.textContent = "JSON";
      const aPdf = document.createElement("a");
      aPdf.className = "btn btn-xs";
      aPdf.href = d.pdf_url;
      aPdf.textContent = "PDF";
      actions.appendChild(aJson);
      actions.appendChild(aPdf);
      row.appendChild(meta);
      row.appendChild(actions);
      box.appendChild(row);
    }
    const selectedId = items.some((d) => d.submission_id === sel.value) ? sel.value : prevVal;
    if (selectedId && items.some((d) => d.submission_id === selectedId)) sel.value = selectedId;
    const selected = getSelectedRevisionEntry();
    updateSavedScreenshotHints(selected);
    if (selected) await applySelectedRevisionTarget();
    else renderPreflightGuard();
  } catch (_) {}
}

(function boot() {
  wireEvents();
  refreshAll();
  loadQuotaAndCatalog();
  loadClusters();
  loadSavedDossiers();
  scheduleNextPoll();
})();
