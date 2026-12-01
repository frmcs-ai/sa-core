// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package state is the substrate's Nudsf client — the ONE state path
// for control-plane NFs.
//
// Every authoritative UE/session context that today lives in process
// memory is moved behind this client per the implementation contract:
// "state lives outside the pod." NFs PUT a serialised context keyed
// by SUPI/GUTI/etc., GET it on the next inbound message (possibly
// arriving at a different replica after pod failover), and DELETE it
// at procedure end.
//
// Per TS 29.598 §5.2.2 + §6.1.3.3, the Records resource exposes:
//
//	{apiRoot}/nudsf-dr/v1/{realmId}/{storageId}/records/{recordId}
//
// This package wraps the chi-server-paired generated client from
// codecs/gen/sbi/nudsf_datarepository — same source of truth as the
// UDSF server in nf/udsf, so client and server cannot drift apart.
// NFs see only the Record struct here; the generated types are an
// implementation detail.
//
// Phase-1 surface:
//
//	PutRecord    PUT     TS 29.598 §5.2.2.3 / §5.2.2.4 + §6.1.3.3.3.2
//	GetRecord    GET     TS 29.598 §5.2.2.2 + §6.1.3.3.3.1
//	DeleteRecord DELETE  TS 29.598 §5.2.2.5 + §6.1.3.3.3.3
//
// Phase-2 additions (deferred until the UDSF server grows them):
//
//	Block-level CRUD            TS 29.598 §6.1.3.5
//	Tag-based record search     TS 29.598 §6.1.3.2 (RecordCollection)
//	Subscriptions / notify      TS 29.598 §5.2.2.7
package state
