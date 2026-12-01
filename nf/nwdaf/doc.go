// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package nwdaf is the MMT Studio Core NWDAF — the Network Data
// Analytics Function (TS 23.288, TS 29.520).
//
// Status: **live** — Nnwdaf_EventsSubscription
// Subscribe/Update/Unsubscribe/Notify (TS 29.520 §4.2.2) and
// Nnwdaf_AnalyticsInfo GetAnalytics (§4.3.2.2) are implemented in
// internal/server and wired through app.go. app_test.go exercises the
// whole path including replica failover of the subscription and the
// ingest→compute→notify E2E.
//
// # Surface
//
//   - Nnwdaf_EventsSubscription Subscribe (TS 29.520 §4.2.2.2), update
//     via PUT (§4.2.2.2.3), and Unsubscribe (§4.2.2.3) — a consumer
//     (PCF/AMF/SMF) subscribes to an analytics event; the NWDAF stores
//     the subscription. **Implemented.**
//   - Nnwdaf_EventsSubscription_Notify (§4.2.2.4) — every fresh
//     analytics computation matches the persisted subscriptions on the
//     analytics event and POSTs an NnwdafEventsSubscriptionNotification
//     (§5.1.6.2.4) to each subscriber's notificationURI: NF_LOAD
//     carries nfLoadLevelInfos (§5.1.6.2.31), SLICE_LOAD_LEVEL carries
//     sliceLoadLevelInfo (§5.1.6.2.6). Delivery is async + best-effort
//     (a failure is logged and implicitly retried on the next fresh
//     computation; the narrowed model has no failure bookkeeping, so no
//     drop-after-N policy). The narrowed EventSubscription carries no
//     nfInstanceIds filter, so the event is the whole fan-out match;
//     NF_EE/SLICE_EE are AnalyticsInfo-only (not in the NwdafEvent
//     enum) and are never notified. **Implemented.**
//   - Periodic notifications (§5.1.6.2.3 / §5.1.6.3.3) — an
//     EventSubscription with notificationMethod PERIODIC +
//     repetitionPeriod is reported on a persistent timer
//     (entityKey=subscriptionId, ID "rep-period") on the etcd-backed
//     platform/scheduler: the fire (leader pod, survives pod kills)
//     re-loads the subscription from UDSF, computes the current
//     analytics through the same compute path GetAnalytics uses,
//     delivers, re-arms; Unsubscribe cancels, a fire for a deleted
//     subscription is a stale no-op. Periods are floored at 10s
//     (operational choice, internal/server/periodic.go). Narrowed:
//     PERIODIC is supported for NF_LOAD/SLICE_LOAD_LEVEL and the
//     subscription must name its subject (nfTypes/snssais,
//     §5.1.6.2.3); requires ETCD_ENDPOINTS, else periodic
//     subscriptions are accepted but never fire (warned at startup).
//     **Implemented.**
//   - Nnwdaf_EventsSubscription_Transfer (§4.2.2.5) — POST /transfers
//     (§5.1.3.4) with an AnalyticsSubscriptionsTransfer (§5.1.6.2.40):
//     PREPARE persists an Individual NWDAF Event Subscription Transfer
//     resource in UDSF (201+Location), TRANSFER executes — this NWDAF
//     adopts each nwdafEvSub as a live subscription (record + fan-out
//     index + periodic timer) and, when prevSub (§5.1.6.2.68) names
//     the old subscription, announces the takeover to the consumer
//     with the transfer-form notification (oldSubscriptionId +
//     resourceUri, §5.1.6.2.4 NOTE 1) — 204. PUT /transfers/{id}
//     updates (PREPARE) or executes-and-removes (TRANSFER); DELETE
//     cancels (§5.1.3.5). Narrowed: no PartialAnalyticsSubTransfer
//     (accept/reject whole, no failTransEventReports), no TS 29.552
//     data-collection coordination, one transReqType per request.
//     **Implemented.**
//   - Nnwdaf_AnalyticsInfo GetAnalytics (TS 29.520 §4.3.2.2) — a
//     one-shot analytics query. Results (load level + confidence +
//     validity window) are cached in UDSF (storage=analytics-cache) and
//     served from cache while fresh, so an analytic is consistent across
//     replicas and survives a pod kill. **Implemented.**
//   - Nnwdaf_MLModelProvision Subscribe/Unsubscribe (TS 29.520 §4.10.2)
//     — the **MTLF** role: a consumer (the AnLF or another NF)
//     subscribes to be provided with a trained ML model for an
//     analytics event. **Implemented.** MLModelTraining (§4.11) and
//     the federated-learning variants are later slices.
//   - The remaining ML / data-management services (MLModelTraining
//     §4.11 and the federated-learning variants) are later slices.
//
// # State posture
//
// Event subscriptions (AnLF) and ML-model provisioning
// subscriptions (MTLF, storage=mlmodel-subs) live in UDSF (realm=nwdaf) so any NWDAF replica can serve the
// Unsubscribe for a subscription a killed peer created (the Phase-3
// hinge pattern). The notification fan-out reads the same UDSF records
// via a small index record (storage=event-sub-index), so subscriptions
// — and therefore future notifications — survive any pod kill; the
// index is maintained read-modify-write and tolerates cross-replica
// races the same way the DCCF collected-data window does (worst case:
// one missed notification round, delivery is best-effort anyway).
// Repetition-period timers are not pod state either — they live in
// etcd (platform/scheduler, prefix NWDAF_SCHEDULER_PREFIX) and fire on
// whichever replica holds leadership. Transfer requests
// (storage=sub-transfers) follow the same UDSF pattern. GetAnalytics
// is stateless.
//
// # Analytics from collected telemetry (the closure)
//
// When a DCCF endpoint is configured (NWDAF_DCCF_ENDPOINT) the AnLF
// computes analytics over the samples the DCCF collected once
// (Ndccf_DataManagement_Fetch, TS 29.574 §4.2.2.5) — telemetry that
// originates as OpenTelemetry / eBPF via platform/telemetry. The
// supported analytics form a small (metric × subject) matrix
// (analyticsCatalog):
//
//	NF_LOAD          load, per NF      (TS 23.288 §6.5)   — nf-type
//	SLICE_LOAD_LEVEL load, per slice   (TS 23.288 §6.3)   — snssai
//	NF_EE            EE bit/J, per NF  (TS 28.554 §6.7.4.1) — nf-type
//	SLICE_EE         EE bit/J, per slice (TS 28.554 §6.7.2.1) — snssai
//
// Load = mean(loadLevel); EE = Σ data volume / Σ energy. Confidence
// scales with sample count. The subject (nf-type or snssai) folds into
// the cache key. Without a DCCF/subject the analytic falls back to a
// deterministic stub. See docs/telemetry-analytics.md.
package nwdaf
