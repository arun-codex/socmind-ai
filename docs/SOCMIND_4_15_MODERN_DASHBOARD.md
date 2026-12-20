# SOCMind AI 4.15 — Threat Map Repair & Modern SOC Dashboard

**Branch:** `feature/modern-dashboard-4-15` (branched from `feature/threat-map-4-14` @ `1a2f9ca`)  
**Worktree:** `/mnt/Projects/SOCMind-Ai-4-12`  
**Preview URL:** `http://127.0.0.1:13100` (API: `http://127.0.0.1:18100`, isolated PG16: `127.0.0.1:55434` / `socmind_412`)

## Root Cause Found (Threat Map Not Displaying)

1. **No WebGL Fallback:** Browser verification with `--disable-webgl` reproduced the exact failure: MapLibre GL JS failed to acquire a WebGL context, leaving `/threat-map` displaying only a blank text message (`"Map Renderer Fallback Active"`) with **zero geographic map rendered**.
2. **Duplicate Map Implementation & Theme Class Mismatch:** MapLibre logic lived directly inside `/threat-map/page.tsx`, preventing reuse on the main `/` dashboard, and some container utilities referenced undefined CSS custom properties instead of the Tailwind design tokens (`bg-surface`, `border-border`, `text-ink`, `text-muted`).
3. **Stale Byte-Order Mark (BOM):** Cleaned the UTF-8 BOM on line 1 of `apps/web/src/app/threat-map/page.tsx`.

## Implemented Fixes & Modernization

1. **Shared `<WorldThreatMap />` Component** (`apps/web/src/components/features/world-threat-map.tsx`):
   - Primary renderer: **MapLibre GL JS** using local `/geo/world.json` (177 Natural Earth Admin-0 countries, HTTP 200, 838 KB) and local `/geo/maplibre-gl-worker.mjs` (HTTP 200, 524 KB). Zero paid APIs or external map tile calls.
   - Automatic **Interactive SVG World Map Fallback** whenever WebGL is unavailable or fails to initialize: renders all **182 SVG `<path>` elements** with equirectangular projection, graticule lines, drag-to-pan, zoom (`+`/`-`), reset view (`↻`), country hover tooltips, severity-colored markers, destination asset rings, curved arcs, and click-to-investigate handlers.
   - Cleans up MapLibre instances, popups, and listeners on unmount. Respects `prefers-reduced-motion` and light/dark themes.
2. **Streamlined `/threat-map` Page** (`apps/web/src/app/threat-map/page.tsx`):
   - Removed 399 lines of duplicated map code; route bundle dropped from **`311 kB` → `9.76 kB`**.
   - Retains 6 authoritative KPI cards, all filters, playback speed controls, SSE live stream badge, and slide-over investigation drawer.
3. **Modernized Main `/` SOC Dashboard** (`apps/web/src/app/page.tsx`):
   - **Global Command Bar:** Live SSE stream status (`connected`), last-sync timestamp, monitored assets & collectors counters, Gemini telemetry status (`disabled`), **Refresh**, **Export CSV**, and **Full Threat Map** button.
   - **Embedded Global Threat Map:** Reuses `<WorldThreatMap compact heightClass="h-[290px]" />` directly on `/`, always visible even when empty (zero fabricated attacks).
   - **Infrastructure Health Strip:** Real counts and contextual links for Websites, Cloud Servers, Docker Hosts, Wi-Fi & Networks, Endpoints, GitHub Repos, and Command Center.
   - Preserves all 21 classic sidebar links, 4 groups, authentication, RBAC, Demo/Live isolation, `ActivityChart`, `SeverityDonut`, alerts table, and `AlertDrawer`.

## Actual Verification Results

- **Backend pytest:** **45 / 45 passed in 32.33s** (zero failures).
- **Frontend:** `npx tsc --noEmit` (`0` errors) and clean `npm run build` (`38` static routes + `1` dynamic route `/api/v1/infra/stream`).
- **Playwright (`verify_415.cjs` on `http://127.0.0.1:13100`):**
  - Classic sidebar links: **21**
  - **WebGL mode across 5 viewports (`1920`, `1440`, `1280`, `768`, `390` on `/` and `/threat-map`):** **10 / 10 PASS**, `0px` horizontal overflow, nonzero map dimensions (`364×290` → `1070×500`), `consoleErrors: []`, `pageErrors: []`.
  - **WebGL-disabled SVG Fallback (`--disable-webgl`):**
    - `/`: `rendered: true`, `countryPaths: 182`, `753×290`
    - `/threat-map`: `rendered: true`, `countryPaths: 182`, `753×500`
    - `consoleErrors: []`, `pageErrors: []`.

## Screenshots Visually Inspected

- `scratch/lab412/shots/dash-415-1440.png` (modern desktop dashboard with embedded Threat Map + Infrastructure Health)
- `scratch/lab412/shots/dash-415-768.png` (tablet layout)
- `scratch/lab412/shots/dash-415-390.png` (mobile layout, 0px overflow)
- `scratch/lab412/shots/tm-415-1440.png` (WebGL Threat Map)
- `scratch/lab412/shots/tm-415-svg-fallback.png` (`--disable-webgl` interactive SVG fallback showing 182 country polygons)
- `scratch/lab412/shots/dash-415-svg-fallback.png` (`--disable-webgl` dashboard embedded SVG map)

## Remaining Limitations & Boundaries

- Live public IP geolocation requires mounting a local GeoLite2 `.mmdb` file (`GEOIP_DB_PATH`).
- Real Windows host Event Log (4624/4625) collection remains pending external Windows host access.
- Gemini and external telemetry sharing remain disabled (`ai_enabled: false`, `allow_external_data: false`).
- No push to GitHub, no merge into `main`, no Azure deployment, and no production credential or firewall modifications were performed.
