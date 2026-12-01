// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package udm is the 3GPP Unified Data Management NF.
//
// Surface: the UEAU service per TS 29.503 §5.4 — mints 5G-AKA
// Authentication Vectors for the AUSF + persists the AuthEvent on the
// AUSF's confirmation — fronted by the SIDF (TS 33.501 §6.12.2), which
// de-conceals a SUCI to the SUPI before the subscription lookup.
//
// The SDM service (Nudm_SDM, TS 29.503 §5.2) is also live as a
// stateless read-through to the UDR (internal/server/sdm.go, mounted
// under /nudm-sdm/v2):
//   - GetAmData (§5.2.2.2.3) — subscribed S-NSSAIs + UE-AMBR for the
//     AMF at registration.
//   - GetSmfSelData (§5.2.2.2.4) — per-S-NSSAI DNN configurations
//     (incl. the default DNN) for the SMF at PDU Session Establishment.
//   - GetSmData (§5.2.2.2.5) — per-S-NSSAI/per-DNN session config (PDU
//     session types, SSC modes, session-AMBR) for the SMF.
//
// The UECM service (Nudm_UECM, TS 29.503 §5.3) tracks the serving AMF
// (internal/server/uecm.go, mounted under /nudm-uecm/v1): Registration
// (§5.3.2.2), Get (§5.3.2.5), and Deregistration (§5.3.2.4), with the
// AMF context held in the UDR so any UDM replica can answer. When a new
// AMF supersedes a prior one, the UDM pushes a Deregistration
// Notification (§5.3.2.3) to the old AMF's deregCallbackUri.
//
// SMF Session Management (SM) data and the PP / EE services land as
// follow-ups.
//
// # SIDF (Subscription Identifier De-concealing Function)
//
// GenerateAuthData accepts either a bare SUPI or a SUCI in NAI form
// (suci-0-mcc-mnc-ri-scheme-hnKeyId-schemeOutput, TS 23.003 §2.2B).
// internal/sidf parses it and, for the ECIES protection schemes
// (Profile A = X25519, Profile B = secp256r1; TS 33.501 Annex C),
// de-conceals it with the home-network private key (UDM_HN_KEYS,
// selected by the SUCI's Home Network Public Key Id) via
// internal/crypto/mmt_crypto. Null-scheme SUCIs need no key. Only the
// UDM holds the HN private key, which is why the SIDF lives here.
//
// Internal flow for GenerateAuthData (TS 29.503 §5.4.2.2.2):
//
//  0. SIDF: if the identifier is a SUCI, de-conceal it to the SUPI.
//  1. Pull the AuthenticationSubscription for the SUPI from UDR
//     (Nudr_DataRepository client, the generated SBI client).
//  2. Choose the SQN: bump the persisted floor by 1, OR — when the
//     request carries ResynchronizationInfo (a sync failure, the AUSF
//     re-sending with the UE's AUTS) — recover SQN_MS from the AUTS
//     (auth.Resync: AK*=f5*, SQN_MS=AUTS⊕AK*, MAC-S=f1* verified),
//     TS 33.102 §6.3.5/§C.3.2, and re-base to SQN_MS + 1.
//  3. Compute the AV with internal/crypto/mmt_crypto:
//     MAC-A   = Milenage.F1 (TS 35.205/206/207)
//     RES, CK, IK, AK = Milenage.F2345
//     AUTN    = SQN ⊕ AK || AMF || MAC-A         (TS 33.102 §6.3)
//     XRES*   = ConvA4(CK, IK, SN-Name, RAND, RES)  (TS 33.501 §A.4)
//     KAUSF   = ConvA2(CK, IK, SN-Name, SQN⊕AK)    (TS 33.501 §A.2)
//  4. PATCH the new SQN floor back to UDR (Nudr JSON-Patch).
//  5. Return AuthenticationInfoResult{AuthType=5G_AKA, AV=...}.
//
// Phase-1 simplifications:
//   - enc_permanent_key / enc_opc_key columns hold plain hex (the
//     "encrypted at rest" cipher is a no-op for now; production
//     swaps in an Encryptor wrapping AES-GCM with a KEK).
//   - One read + one patch per AV mint — concurrent requests for the
//     same SUPI can race the SQN. Documented as a Phase-2 cleanup.
//   - EAP-AKA' is deferred (5G-AKA only). The SQN re-synchronisation
//     flow IS implemented (see step 2 above).
package udm
