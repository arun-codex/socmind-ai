# Live Threat Intelligence Map (`/threat-map`)

The Threat Map visualizes geographic concentrations of alerts using MapLibre GL JS and an offline-capable GeoJSON country boundary dataset (`/geo/world.json`).

## Threat Map Data Flow

```mermaid
flowchart LR
  Alerts[("Alerts Table (filtered by data_mode)")] --> Backend["GET /api/v1/threat-map"]
  Backend --> Mode{"data_mode?"}
  Mode -->|demo| SimGeo["Simulated RFC 5737 / Region Coordinates\n(is_simulated = true)"]
  Mode -->|live| GeoIP["resolve_ip_location(ip)\nCache -> Optional .mmdb -> NULL"]
  SimGeo --> Filter{"Valid lat/lon?"}
  GeoIP --> Filter
  Filter -->|No / Private IP| Unlocated["Increment summary.unlocated_events\nNever invent coordinates"]
  Filter -->|Yes| Markers["Emit Marker + Optional Asset Arc"]
  Markers --> UI["MapLibre GL JS Canvas\n(Cluster / Heatmap / Arc Layers)"]
```

## Features & Visual Controls

- **Visual Modes**: `SOC Operations` (deep obsidian/slate contrast) and `Standard Geo` (clean cartographic contrast), synchronized automatically with Light and Dark app themes.
- **Data Layers**: Toggleable geographic marker clustering (`circle` + count labels), event density `heatmap`, and dashed `line` connection arcs.
- **Historical Playback**: Time-progression slider (`10%`–`100%`) with automated `Replay` animation.
- **Interactive Inspection**: Clicking any marker or country alert item opens a detail panel with approximate city/country, source IP, rule IDs, risk score, and direct `View Alert` and `Ask AI Copilot` actions.
