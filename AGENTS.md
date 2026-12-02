# AGENTS.md — Judol Hunter

> Universal AI agent instructions for this repository (Single Source of Truth). Follow Obsidian `Agent_Memory` architecture & quality gates cleanly.

## 1. Project Overview & Map
- **Purpose:** Passive OSINT illegal-website scraper, Indonesia-targeted verifier, and multi-model AI failover classifier for IMPHNEN Hackathon Anti-Judol (`max 20 URLs/batch`, real-time CSV + chunk-20 TXT sink).
- **Stack:** Python 3.14 + FastAPI + Uvicorn + SQLite WAL + curl_cffi + selectolax + httpx | Vanilla CSS + JS monitoring console (`web/`).
- **Directory Layout:**
  - `judol_hunter/domain/` — Pure URL canonicalization, official/news negative filters, Indonesia targeting, single-pass HTML scoring (zero SQLite/HTTP I/O).
  - `judol_hunter/storage/` — Split-connection SQLite WAL (`repository.py`), one-time non-ID cleanup (`cleanup.py`), atomic CSV/TXT file sink (`csv_sink.py`).
  - `judol_hunter/services/` — Passive collectors (`urlscan`, `ip_pivot`, `certstream`), pooled HTTP verifier (`verifier.py`), multi-model AI failover (`ai_client.py`, `ai_judge.py`), worker orchestration (`coordinator.py`).
  - `judol_hunter/api/` — FastAPI HTTP routes, Pydantic DTOs, StaticFiles `/static` mount (`app.py`).
  - `judol_hunter/web/` — Matte-black monitoring UI (`index.html`, `styles.css`, `app.js`).
  - `judol_hunter/*.py` — Backward-compatible module re-exports + `config.py` + `cli.py`.

## 2. Verification Commands
```bash
.venv/bin/python -m compileall -q judol_hunter tests
.venv/bin/pytest -v
node --check judol_hunter/web/app.js
.venv/bin/judol-hunter check-ai
```

## 3. Repository Boundaries & Invariants
- **Layering:** Dependencies point inward (`api -> services -> storage -> domain`). Never put SQLite queries inside `domain/` or FastAPI routes inside `storage/`.
- **Database Performance:** Maintain composite status-first indexes (`idx_candidates_status_latest`, `idx_candidates_status_needs_ai`), keep `get_stats()` 2s TTL cache invalidated strictly post-commit inside `_write_tx()`, and verify sort/filter changes with `EXPLAIN QUERY PLAN`.
- **Connection Pooling:** Reuse shared `httpx.AsyncClient` and `curl_requests.AsyncSession` pools keyed to the active event loop and always close via `.aclose()` in shutdown `lifespan()`.
- **Indonesia Target Gate:** Fast-Track deterministik requires explicit Indonesian signals (`has_strong_id_signal`) and rejects foreign targets (`tr`, `vi`, `zh-hk`, foreign currencies). Ambiguous pages go to `needs_ai`.
- **Frontend Hygiene:** Zero `innerHTML` (strict `createElement` + `textContent`), notification popups sit top-right and fire strictly on AI `HTTP 429` limits (`AI_RATE_LIMIT` / `is_limit`), polling respects `document.hidden` and deduplicates in-flight requests.
- **Secrets:** Never expose raw API keys in `/api/*`, logs, or Git; mask secrets (`****xxxx`) and ignore `.env` / `data/`.
