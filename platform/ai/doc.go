// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package ai is the MMT Studio Core stateless intelligence substrate —
// the shared library that makes the core AI-native and 6G-ready.
//
// # Status: forward-looking (pre-standard 6G)
//
// Unlike the rest of platform/, this package is NOT grounded in a
// frozen 3GPP stage-3 specification — 6G (Rel-20+) is not standardised
// at the time of writing. Its concepts are anchored to the Rel-19
// AI/ML framework in TS 23.288 (NWDAF AnLF/MTLF split, ML model
// lifecycle, the ADRF/DCCF/MFAF data fabric) and to the O-RAN /
// AI-native-6G direction, and it is deliberately built so that the
// standardised interfaces can slot in later without reshaping it.
// Everything here is marked as forward-looking so it is never confused
// with the spec-grounded surfaces the rest of the core enforces.
//
// # What it provides
//
//   - A stateless **model registry** ([Registry]): versioned model
//     metadata + artifact references. Registry state is externalised
//     through a [Store] (UDSF/durable tier in production), never held
//     as authoritative in-pod state — so any pod reloads a model from
//     the registry and the stateless invariant of the core is kept.
//   - A stateless **inference** surface ([Engine]): load-by-reference,
//     produce output. The default [DeterministicEngine] is a
//     reproducible stub; a real runtime (ONNX/torch/…) implements the
//     same interface without touching callers.
//   - **Closed-loop** control ([ControlLoop]): a MAPE-K
//     (Monitor–Analyse–Plan–Execute–Knowledge) primitive that turns an
//     observation into a decision via inference, with the knowledge
//     (recent decisions) externalised through the same [Store].
//
// # Statelessness
//
// The whole substrate composes over a [Store] and holds no
// authoritative state in memory: model artifacts live behind a URI in
// an object store, model metadata + the registry index + closed-loop
// knowledge live in the Store (UDSF), and inference is a pure function
// of (model, input). A NAIF (Network AI Function) pod is therefore as
// fungible as every other NF in the core.
package ai
