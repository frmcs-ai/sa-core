<!-- Copyright (c) 2026 MakeMyTechnology. All rights reserved. -->

# OAM Console (local GUI)

A self-contained local operations & management console for the MMT Studio
Core — a Bootstrap single-page app with a **left pane of NF blocks** and a
**right pane** whose horizontal tabs show each block's **Overview /
Config (CM) / FM (alarms) / KPI (PM) / Interfaces**.

![OAM Console](../../docs/images/oam-console.png)

## Run

```bash
go run ./cmd/oam-gui                    # sample model → http://localhost:8088
OAM_GUI_LIVE=1 go run ./cmd/oam-gui     # scrape the live fleet (see Live mode)
```

Everything is embedded (`go:embed`) — Bootstrap 5 + Icons are vendored
under `static/vendor/`, so the binary runs **offline** with no CDN.

## What it is (and isn't)

This is the local counterpart to the **OSS/BSS management plane**
(TS 28.5xx): the OSS/BSS drives PM/FM/CM at fleet scale; this console gives
a single-node operator the same shapes without a full OSS.

- **Read** — FM alarms (TS 28.532/28.545) and KPI/PM counters
  (TS 28.552/28.554) per NF.
- **Write** — CM: edit an NF's configuration item (`PUT`), acknowledge/
  clear an alarm (`POST`).

Block **identity** (group, workload kind, SBI path, interfaces, specs,
state store) is grounded in the codebase and `docs/features`. In the
default (sample) mode the **Config / Alarms / KPIs are seeded data**;
**Live mode** replaces status / KPIs / alarms with live scrapes.

## Live mode

Set `OAM_GUI_LIVE=1` and the console polls every NF's management
endpoints on an interval and folds the result into the model:

- **`/readyz`** (probe port, default `:8081`) → block **status** (`up` if
  all readiness checks pass, `degraded` if one fails, `down` if
  unreachable) and derives **FM alarms** from failed checks.
- **`/metrics`** (metrics port, default `:9090`, Prometheus text) →
  live **KPI** cards: resident memory, heap, goroutines, open FDs, CPU
  time, uptime, and any NF-specific `fivegc_*` series.

The navbar shows a **LIVE** badge + a manual **refresh** button
(`POST /api/refresh`); each block shows a `live · <time>` /
`unreachable` / `sample data` indicator. Sample mode still works fully
offline for demos.

Endpoints are resolved as `<scheme>://<id>.<domain>:<port>/…`:

| Env | Default | Meaning |
|---|---|---|
| `OAM_GUI_LIVE` | (off) | `1`/`true` enables scraping |
| `OAM_GUI_TARGET_SCHEME` | `http` | scheme |
| `OAM_GUI_TARGET_DOMAIN` | `mmt-5gc.svc` | service domain |
| `OAM_GUI_PROBE_PORT` | `8081` | `/readyz` port |
| `OAM_GUI_METRICS_PORT` | `9090` | `/metrics` port |
| `OAM_GUI_POLL_SECONDS` | `15` | scrape period |
| `OAM_GUI_TARGET_<ID>` | — | host override for one NF (e.g. `OAM_GUI_TARGET_AMF=localhost`) |

```bash
# scrape a single NF running locally
OAM_GUI_LIVE=1 OAM_GUI_TARGET_AMF=localhost \
  OAM_GUI_PROBE_PORT=8081 OAM_GUI_METRICS_PORT=9090 go run ./cmd/oam-gui
```

## API

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/model` | all blocks + group order + `live` flag |
| GET | `/api/summary` | navbar counters (status + alarms by severity) |
| GET | `/api/nfs/{id}` | one block |
| PUT | `/api/nfs/{id}/config` | write a config item `{key,value}` (editable only) |
| POST | `/api/nfs/{id}/alarms/{alarmID}/clear` | clear an FM alarm |
| POST | `/api/refresh` | trigger an immediate live scrape (live mode) |

Reference: the private repo's `core/webservice` (Go + Bootstrap OSS).

## Layout

```
oam/gui/
  model.go     NF/substrate block catalogue + sample CM/FM/KPI
  server.go    chi router, JSON API, embedded static
  poller.go    live /readyz + /metrics scraper (opt-in)
  static/
    index.html app.css app.js
    vendor/     bootstrap(.min.css/.bundle.min.js) + bootstrap-icons + fonts
cmd/oam-gui/   binary
```
