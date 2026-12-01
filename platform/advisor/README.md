# Timetable-driven advisory layer

Predicts scheduled load and pre-warms the core **before** it arrives —
then explains what it did, and what the autoscaler refused.

## Why a railway core can predict when a public one cannot

Autoscaling on observed saturation is reactive by construction:

```
sustain window 90s + cooldown 3min + pod start + pointer lease + NG Setup
                            ≈ 5 minutes
```

Five minutes from load arriving to capacity serving it. For a public
network that is just the cost of doing business — nobody knows what
subscribers will do next.

**A railway network's load is scheduled.** A timetable says a service
enters an area at 07:42 and its cab radios, on-board units and consist
devices will attach. That is not extrapolation from a noisy series; it
is a published plan, usually with hours of notice. Predicting from it
is arithmetic, and it is right for the same reason the timetable is.

## What the advisor may do — the whole safety argument

It emits one thing: a **temporary raise of the autoscaler's minimum
replica floor**. That is the weakest actuation available, chosen
deliberately:

| | |
|---|---|
| can only **add** capacity | never removes any |
| clamped by `Max` and **`HardMax`** | cannot break the 64-pointer protocol bound |
| **expires on its own** | a stale prediction cannot pin the fleet high |
| **cannot override a refusal** | if `udsf-pool` binds, replicas still are not added |

So **a wrong prediction costs money, never an outage.** The
deterministic governor in `platform/autoscale` remains the only thing
that acts. Every one of those properties has a test.

## The arithmetic

Two candidate answers; the larger wins, then headroom:

- **contexts** — peak concurrent devices ÷ devices-per-replica
- **burst** — the sharpest movement's devices ÷ attach window ÷
  registrations-per-second-per-replica

The **burst usually binds**, and that is the non-obvious part: a
consist attaching within 30 seconds is a far sharper transient than the
steady context count it settles into. `Forecast.Driver` names which
term won, because "we need 3 replicas" is not useful without "because
of the attach rate, not the device count".

Peak is **concurrent, not total**: twenty services spread across an
hour need far less core than five arriving together.

## The LLM is optional and cannot influence a number

`Narrator` takes a read-only `Brief` and returns **prose**. The
interface has no way to express a replica count, a threshold or a
policy change — it returns a string, and the caller only stores it.

That is not a limitation to lift later. It is what lets an operator
adopt timetable pre-warming **without** accepting a language model into
their core network's control path. `TemplateNarrator` is the
deterministic default: no model, no network call. If a real model's
output is not clearly better than that baseline, it is not earning its
place.

Run with no `Narrator` at all and pre-warm behaviour is identical.

## Timetable format

```json
[
  {"id":"IC101","area":"western","devices":40,
   "from":"2026-08-15T07:10:00Z","until":"2026-08-15T07:40:00Z","kind":"scheduled"}
]
```

`devices`, not trains — a service brings a cab radio, several on-board
units and possibly a maintenance terminal, and the core cares about the
device count. The operator's export does that expansion.

Malformed rows are **rejected, not skipped**: silently dropping one
would under-predict, and under-prediction is the single failure
direction that hurts.

## Configuration

| field | note |
|---|---|
| `Lead` | how far ahead to look. **Must exceed ~5 min** or pre-warming arrives no earlier than reacting — `New` rejects a shorter one |
| `Horizon` | how much timetable past `Lead` to consider |
| `Area` | scopes movements to this core's geography; empty = all |
| `Model` | devices→replicas; mirrors `scaling/core/DIMENSIONING.md` and carries the same placeholder caveat |

## What this does not do

- **It does not predict the unscheduled.** Disruption, evacuation and
  emergency traffic are exactly when you most need capacity and least
  have a schedule. The reactive governor still covers those — the
  advisor only ever *adds* a floor, so it cannot get in the way.
- **It does not replace capacity planning.** When a forecast is
  clamped by policy, that is reported as a **planning signal**: the
  schedule implies more capacity than the bounds allow, so raise the
  ceiling or add a set before that movement recurs.
- **It has not been validated against a real timetable.** The
  arithmetic is tested; the device-per-service figures an operator
  would supply are not yet real.
