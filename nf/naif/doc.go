// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package naif is the MMT Studio Core NAIF — the Network AI Function.
//
// # Status: forward-looking (pre-standard 6G)
//
// The NAIF is the core's AI-native, 6G-ready control point. It is NOT a
// frozen-spec 3GPP NF — 6G (Rel-20+) is not standardised — so, unlike
// every other NF in this repo, its API is deliberately marked
// forward-looking and its concepts are anchored to the Rel-19 AI/ML
// framework (TS 23.288: NWDAF AnLF/MTLF, the ADRF/DCCF/MFAF data
// fabric) rather than a frozen stage-3 §-citation. It is built so the
// standardised 6G interfaces can slot in without reshaping it.
//
// # Surface (nnaif-ai/v1, forward-looking)
//
//   - Model registry: POST/GET /models, GET/DELETE /models/{id} — a
//     stateless, versioned catalogue of trained models (metadata +
//     artifact references), fed by the NWDAF MTLF.
//   - Inference: POST /inference — serve a registered model against a
//     feature vector (stateless; a real ONNX/torch runtime slots in
//     behind platform/ai.Engine).
//   - Closed loop: POST /control — one MAPE-K
//     (Monitor–Analyse–Plan–Execute–Knowledge) iteration: infer against
//     the observation's model, decide an action via policy, and record
//     the decision in the externalised knowledge log.
//   - MLOps: POST /drift-check — compare a live metric snapshot against
//     the served model's training baseline and, on drift, trigger a
//     retrain (a new TRAINING version with lineage); POST
//     /models/{id}/promote — mark a version READY and retire the prior
//     one. Keeps in-network models fresh (anchored to the MTLF model
//     lifecycle, TS 23.288 clause 6).
//
// # State posture
//
// Built entirely over platform/ai, which externalises all state through
// a UDSF-backed store (realm=naif): the model registry, its index, and
// the closed-loop knowledge log all live in UDSF, and inference is a
// pure function of (model, input). No model weights or catalogue are
// pinned to a pod as authoritative state, so a NAIF pod is as fungible
// as every other NF — any replica serves the next inference/decision
// from UDSF (the Phase-3 hinge pattern applied to the AI plane).
package naif
