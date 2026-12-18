# Troubleshooting Guide

## 1. `Cross-origin write request rejected` on Login or Mutations
- **Cause**: Browser origin (e.g., `http://127.0.0.1:3000` vs `http://localhost:3000`) is missing from `ALLOWED_ORIGIN`.
- **Fix**: Set comma-separated origins in dev: `ALLOWED_ORIGIN=http://localhost:3000,http://127.0.0.1:3000`.

## 2. Threat Map Shows Country Outlines or Blank Area Without Markers
- **Cause**: MapLibre web worker failed to resolve in bundled chunks, or GeoJSON data has not loaded yet.
- **Fix**: Verify `apps/web/public/geo/world.json` and `apps/web/public/geo/maplibre-gl-worker.mjs` exist and `maplibregl.setWorkerUrl("/geo/maplibre-gl-worker.mjs")` is called before constructing `new maplibregl.Map(...)`. Ensure you are viewing the matching `Demo` or `Live` data mode containing geolocated alerts.

## 3. `SEED_ADMIN_PASSWORD` / Login Credentials Unknown
- **Cause**: Hardcoded development passwords were removed in Phase 2/3 security hardening.
- **Fix**: Supply `SEED_ADMIN_PASSWORD` and `SEED_ANALYST_PASSWORD` when running `python -m socmind_service.seed`, or read the one-time generated passwords printed by `seed.py` in interactive CLI output.

## 4. Copilot Returns Deterministic Output When Ollama/OpenAI Is Desired
- **Cause**: `AI_ENABLED` defaults to `false` and `AI_ALLOW_EXTERNAL_DATA` defaults to `false`.
- **Fix**: Configure `AI_ENABLED=true`, `AI_PROVIDER=ollama|openai`, `AI_MODEL`, and `AI_BASE_URL` (plus `AI_ALLOW_EXTERNAL_DATA=true` for remote APIs) and restart `uvicorn`.
