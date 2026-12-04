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
  currentInvestigation: null,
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
    $("cluster-scan-status").textContent = "Memindai favicon mmh3 & tracker kandidat...";
    try {
      const res = await api("/api/clusters/scan", {
        method: "POST",
        body: JSON.stringify({ limit: 30 }),
      });
      $("cluster-scan-status").textContent = `${res.scanned || 0} domain selesai dipindai.`;
      renderClusterList(res.clusters || []);
    } catch (err) {
      $("cluster-scan-status").textContent = `Gagal scan klaster: ${err.message}`;
    } finally {
      $("btn-scan-clusters").disabled = false;
    }
  });

  $("btn-refresh-dossiers").addEventListener("click", () => {
    loadSavedDossiers();
    loadQuotaAndCatalog();
  });

  $("btn-investigate-domain").addEventListener("click", () => {
    const dom = $("dossier-domain-input").value.trim();
    if (dom) runInvestigation(dom);
  });

  $("dossier-domain-input").addEventListener("input", renderPreflightGuard);
  $("abuse-ref-id").addEventListener("input", renderPreflightGuard);
  for (const shotId of ["shot-main", "shot-deposit", "shot-link-alt", "shot-abuse"]) {
    $(shotId).addEventListener("change", renderPreflightGuard);
  }
  $("dossier-revision-target").addEventListener("change", () => {
    applySelectedRevisionTarget();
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
    if (revEntry && slots.has(slot)) {
      el.hidden = false;
      el.textContent = `Tersimpan dari v${revEntry.revision} (otomatis terbawa)`;
    } else {
      el.hidden = true;
      el.textContent = "";
    }
  }
}

function applySelectedRevisionTarget() {
  const rev = getSelectedRevisionEntry();
  updateSavedScreenshotHints(rev);
  if (!rev) return;
  if (rev.seed_domain) $("dossier-domain-input").value = rev.seed_domain;
  if (rev.category_claim) $("dossier-category-select").value = rev.category_claim;
  const oldCodes = new Set(rev.claims_codes || []);
  for (const chk of document.querySelectorAll('#dossier-claims-checklist input[type="checkbox"]')) {
    if (oldCodes.has(chk.value)) chk.checked = true;
  }
  const firstTicket = (rev.abuse_tickets || []).find((t) => String(t?.ref_id || "").trim());
  if (firstTicket && !$("abuse-ref-id").value.trim()) {
    $("abuse-ref-id").value = String(firstTicket.ref_id || "");
    if (firstTicket.jalur) $("abuse-jalur").value = String(firstTicket.jalur);
    if (firstTicket.tujuan) $("abuse-tujuan").value = String(firstTicket.tujuan);
  }
  updatePointsEstimate();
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
    notes.push("HUNTER_TEAM_CONTACT di .env masih default (ketua@example.com).");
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
  const actCodes = checkedCodes.filter((c) => c.startsWith("ACT_"));
  const rev = getSelectedRevisionEntry();
  const revSlots = new Set(rev?.screenshot_slots || []);
  const hasShot = (slot, inputId) => Boolean($(inputId)?.files?.length) || revSlots.has(slot);
  const hasTicketRef =
    Boolean($("abuse-ref-id").value.trim()) ||
    Boolean((rev?.abuse_tickets || []).some((t) => String(t?.ref_id || "").trim()));

  const blockers = [];
  const warnings = [];

  if (!seedRaw || !seedRaw.includes(".") || /\s/.test(seedRaw)) {
    blockers.push({ text: "Seed domain kosong atau belum valid (contoh: contoh-slot123.xyz)." });
  }
  if (!checkedCodes.length) {
    blockers.push({ text: "Pilih minimal 1 item_code pada checklist Lampiran A." });
  }
  if (actCodes.length && !hasTicketRef) {
    blockers.push({
      text: `Klaim ${actCodes.join(", ")} membutuhkan nomor tiket / aduan (ref_id) asli.`,
      actionLabel: "Isi ref_id",
      onAction: () => $("abuse-ref-id").focus(),
    });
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

  // Non-blocking reminders (warnings only, 0 extra clicks)
  if (selectedSet.has("EVID_BASIC") && !hasShot("main", "shot-main")) {
    warnings.push({ text: "Screenshot Utama (bar URL + jam OS) belum dipilih untuk EVID_BASIC." });
  }
  const payCodes = checkedCodes.filter((c) => c.startsWith("PAY_"));
  const hasAutoPay = Boolean(state.currentInvestigation?.payment_candidates?.length);
  if (payCodes.length && !hasShot("deposit", "shot-deposit") && !hasAutoPay) {
    warnings.push({ text: `${payCodes.join(", ")} dicentang tanpa Screenshot Deposit atau ekstraksi rekening otomatis.` });
  }
  if (actCodes.length && !hasShot("abuse", "shot-abuse")) {
    warnings.push({ text: "Screenshot konfirmasi tiket abuse belum dilampirkan untuk klaim ACT_*." });
  }
  const cls = state.currentInvestigation?.cluster;
  if (cls) {
    if ((selectedSet.has("KLASTER_SIG2") || selectedSet.has("KLASTER_3")) && !cls.has_two_independent_classes) {
      warnings.push({ text: "Klaster belum memiliki >=2 kelas sinyal independen untuk KLASTER_SIG2/KLASTER_3." });
    }
    if (selectedSet.has("KLASTER_10") && Number(cls.total_domains || 0) < 10) {
      warnings.push({ text: `KLASTER_10 dicentang, tetapi klaster baru ${cls.total_domains || 0} domain.` });
    }
  }
  const foundAt = state.currentInvestigation?.found_at;
  if (foundAt) {
    const dtMs = Date.parse(foundAt);
    if (!Number.isNaN(dtMs)) {
      const ageH = Math.max(0, (Date.now() - dtMs) / 3600000);
      if (ageH > 24) {
        warnings.push({
          text: `Umur found_at (${ageH.toFixed(1)} jam) lewat 24 jam; klik Investigasi ulang agar fresh.`,
          actionLabel: "Investigasi ulang",
          onAction: () => {
            const dom = $("dossier-domain-input").value.trim();
            if (dom) runInvestigation(dom);
          },
        });
      }
    }
  }
  if (!rev && seedRaw) {
    const cleanSeed = seedRaw.replace(/^https?:\/\//, "").replace(/^www\./, "").split("/")[0];
    const currClsKey = state.currentInvestigation?.cluster?.cluster_key || "";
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
          applySelectedRevisionTarget();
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

function renderClaimsChecklist(suggestedCodes = []) {
  const box = $("dossier-claims-checklist");
  box.textContent = "";
  const suggested = new Set(suggestedCodes);
  for (const item of state.itemCatalog) {
    const lbl = document.createElement("label");
    lbl.className = "claim-chk-label";
    lbl.title = item.label;
    const chk = document.createElement("input");
    chk.type = "checkbox";
    chk.value = item.code;
    chk.checked = suggested.has(item.code);
    chk.addEventListener("change", updatePointsEstimate);
    const txt = document.createElement("span");
    txt.textContent = `${item.code} (${item.points}p · ${item.verif_class})`;
    lbl.appendChild(chk);
    lbl.appendChild(txt);
    box.appendChild(lbl);
  }
  updatePointsEstimate();
}

function renderClusterList(items) {
  const box = $("cluster-list");
  box.textContent = "";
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
    const meta = document.createElement("div");
    meta.className = "cluster-item-meta";
    const title = document.createElement("div");
    title.className = "cluster-item-title";
    title.textContent = `${c.seed_domain} (${c.domain_count} domain)`;
    const sub = document.createElement("div");
    sub.className = "cluster-item-sub";
    sub.textContent = `${c.label} | kelas: ${(c.signal_classes || []).join(", ") || "-"}`;
    meta.appendChild(title);
    meta.appendChild(sub);

    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn-subtle btn-xs";
    btn.textContent = "Investigasi";
    btn.addEventListener("click", () => {
      $("dossier-domain-input").value = c.seed_domain;
      runInvestigation(c.seed_domain);
    });
    row.appendChild(meta);
    row.appendChild(btn);
    box.appendChild(row);
  }
}

async function runInvestigation(domain) {
  $("btn-investigate-domain").disabled = true;
  $("dossier-inv-summary").textContent = `Menginvestigasi ${domain} (DoH, RDAP, crt.sh, mmh3, deep read-only, AI Netra)...`;
  try {
    const inv = await api("/api/dossier/investigate", {
      method: "POST",
      body: JSON.stringify({ seed_domain: domain }),
    });
    state.currentInvestigation = inv;
    $("dossier-category-select").value = inv.category_claim || "judol";
    const aiText = inv.ai_summary?.summary_id || "";
    if (aiText) $("dossier-summary-override").value = aiText;
    if (inv.rdap?.abuse_email && !$("abuse-tujuan").value.trim()) {
      $("abuse-tujuan").value = inv.rdap.abuse_email;
    }
    const cls = inv.cluster || {};
    $("dossier-inv-summary").textContent =
      `Selesai: HTTP ${inv.http_status} | IP ${inv.origin_ip || "-"} | mmh3 ${inv.favicon_mmh3 || 0} | ` +
      `Klaster ${cls.total_domains || 1} domain (${(cls.signal_classes || []).join(", ") || "-"}) | ` +
      `Abuse: ${inv.rdap?.abuse_email || "-"}`;
    renderClaimsChecklist(inv.suggested_claims || []);
  } catch (err) {
    $("dossier-inv-summary").textContent = `Gagal investigasi: ${err.message}`;
  } finally {
    $("btn-investigate-domain").disabled = false;
  }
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
    const slotInputs = [
      ["main", "shot-main"],
      ["deposit", "shot-deposit"],
      ["link_alt", "shot-link-alt"],
      ["abuse", "shot-abuse"],
    ];
    for (const [slot, inputId] of slotInputs) {
      const f = $(inputId).files?.[0];
      if (f) shots[slot] = await readFileAsDataUrl(f);
    }

    const refId = $("abuse-ref-id").value.trim();
    const abuseTickets = refId
      ? [
          {
            jalur: $("abuse-jalur").value.trim() || "Abuse registrar",
            tujuan: $("abuse-tujuan").value.trim() || "-",
            ref_id: refId,
            status: "Terkirim",
          },
        ]
      : null;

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
    renderClaimsChecklist(state.currentInvestigation?.suggested_claims || ["EVID_BASIC", "EVID_ACTIVE"]);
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
    if (prevVal) sel.value = prevVal;
    updateSavedScreenshotHints(getSelectedRevisionEntry());
    renderPreflightGuard();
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
