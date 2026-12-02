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
    empty.textContent = "Belum ada riwayat model AI terkena limit.";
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

function syncNotifications(items, warnings) {
  const normalized = [];
  for (const ev of items || []) {
    if (!ev || !ev.id || ev.code !== "AI_RATE_LIMIT") continue;
    normalized.push(ev);
  }
  for (const w of warnings || []) {
    if (!w || !w.is_limit) continue;
    const tsBucket = Math.floor(Number(w.timestamp || 0));
    const keyScope = String(w.model || "all");
    normalized.push({
      id: `warn-${w.code}-${keyScope}-${tsBucket}`,
      level: w.level || "warning",
      code: w.code,
      title:
        w.code === "ALL_AI_DOWN" ? "Semua model AI limit" : `AI limit: ${keyScope}`,
      message: w.message,
      timestamp: Number(w.timestamp || Date.now() / 1000),
      isWarning: true,
    });
  }

  normalized.sort((a, b) => Number(b.timestamp || 0) - Number(a.timestamp || 0));
  state.notificationsHistory = normalized.slice(0, 50);

  const freshItems = [];
  for (const ev of normalized) {
    if (state.seenNotifIds.has(ev.id)) continue;
    state.seenNotifIds.add(ev.id);
    if (!state.notifBooted) {
      if (ev.isWarning || ev.code === "AI_RATE_LIMIT") {
        freshItems.push(ev);
      }
    } else {
      freshItems.push(ev);
    }
  }
  state.notifBooted = true;

  if (freshItems.length) {
    const modalOpen = $("notif-modal-backdrop").classList.contains("is-open");
    if (!modalOpen) {
      state.unreadNotifCount += freshItems.length;
    }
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
  if ($("notif-modal-backdrop").classList.contains("is-open")) {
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
    syncNotifications(data.notifications || [], warnings);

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

  $("btn-notif-history").addEventListener("click", () => {
    state.unreadNotifCount = 0;
    updateNotifBadge();
    renderNotificationModal();
    backdrop.classList.add("is-open");
    $("btn-close-notif-modal").focus();
  });

  $("btn-close-notif-modal").addEventListener("click", closeModal);
  $("btn-mark-notif-read").addEventListener("click", () => {
    state.unreadNotifCount = 0;
    updateNotifBadge();
  });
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
}

(function boot() {
  wireEvents();
  refreshAll();
  scheduleNextPoll();
})();
