// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// eapakaprime.go — the EAP-AKA' authentication method (RFC 9048,
// TS 33.501 §6.1.3.1). The UDM returns a transformed AV (CK'/IK');
// the AUSF derives the EAP-AKA' key hierarchy, issues
// EAP-Request/AKA'-Challenge, and on confirmation validates AT_RES +
// AT_MAC and derives K_SEAF from K_AUSF = EMSK[0..255] (Annex F).
package server

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nausf_ueauthentication"
	mmtcrypto "github.com/makemytechnology/mmt-studio-core/internal/crypto/mmt_crypto"
	"github.com/makemytechnology/mmt-studio-core/nf/ausf/internal/auth"
	"github.com/makemytechnology/mmt-studio-core/nf/ausf/internal/client"
	"github.com/makemytechnology/mmt-studio-core/nf/ausf/internal/eapaka"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// postEAPAKAPrime builds the EAP-Request/AKA'-Challenge from a
// transformed AV and persists the auth context (TS 29.509
// §5.2.2.2.2 / RFC 9048).
func (h *Handlers) postEAPAKAPrime(w http.ResponseWriter, r *http.Request, supiOrSuci, snName string, av client.AV) {
	if len(av.CKPrime) != 16 || len(av.IKPrime) != 16 || len(av.RAND) != 16 || len(av.AUTN) != 16 || len(av.XRES) == 0 {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "EAP-AKA' AV incomplete from UDM")
		return
	}
	// Identity for the MK derivation: the SUPI the UDM resolved (falls
	// back to the request identity). RFC 9048 §3.3 keys MK on the peer
	// identity used in the run.
	identity := av.Supi
	if identity == "" {
		identity = supiOrSuci
	}
	keys, err := mmtcrypto.DeriveEAPAKAPrimeKeys(av.CKPrime, av.IKPrime, identity)
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "derive EAP-AKA' keys: "+err.Error())
		return
	}

	// EAP-Request/AKA'-Challenge (RFC 9048 §3): AT_RAND, AT_AUTN,
	// AT_KDF, AT_KDF_INPUT, AT_MAC. The AT_MAC is computed over the
	// finished packet (MAC field zeroed) keyed by K_aut.
	pkt, macOff := eapaka.NewRequest(1, eapaka.SubtypeChallenge).
		AddRAND(av.RAND).
		AddAUTN(av.AUTN).
		AddKDF(eapaka.KDFDefault).
		AddKDFInput(snName).
		AddMACPlaceholder().
		Assemble()
	if macOff < 0 {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "EAP packet missing AT_MAC slot")
		return
	}
	mac := mmtcrypto.EAPAKAPrimeMAC(keys.KAut, pkt)
	copy(pkt[macOff:macOff+16], mac)

	// K_AUSF for EAP-AKA' = EMSK[0..255] (TS 33.501 Annex F); K_SEAF
	// = ConvA6(K_AUSF, SN-Name).
	kausf := keys.EMSK[:32]
	kseaf, err := auth.DeriveKSEAF(kausf, snName)
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "derive K_SEAF: "+err.Error())
		return
	}

	rec := authCtxRecord{
		Supi:   identity,
		KAUSF:  kausf,
		KSEAF:  kseaf,
		SnName: snName,
		EAP:    true,
		XRES:   av.XRES,
		KAut:   keys.KAut,
	}
	blob, err := json.Marshal(rec)
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "encode AuthCtx: "+err.Error())
		return
	}
	if err := h.state.PutRecord(r.Context(), udsfRealm, udsfStorage, supiOrSuci, state.Record{
		Body:        blob,
		ContentType: "application/json",
		TTL:         time.Now().Add(authCtxTTL),
		SchemaID:    "ausf-auth-ctx-v1",
	}); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist AuthCtx: "+err.Error())
		return
	}

	// Reuse the confirmation resource (opaque href to the AMF); the
	// ConfirmationData will carry eapPayload instead of resStar.
	supiEsc := url.PathEscape(supiOrSuci)
	confirmHref := "/nausf-auth/v1/ue-authentications/" + supiEsc + "/5g-aka-confirmation"
	eapPayload := append([]byte(nil), pkt...)
	ctx := gen.UEAuthenticationCtx{
		AuthType:   "EAP_AKA_PRIME",
		EapPayload: &eapPayload,
		UnderscoreLinks: map[string]struct {
			Href *string `json:"href,omitempty"`
		}{
			"eap-session": {Href: &confirmHref},
			"link":        {Href: &confirmHref},
		},
		ServingNetworkName: &snName,
	}
	w.Header().Set("Location", confirmHref)
	h.writeJSON(w, http.StatusCreated, ctx)
}

// confirmEAPAKAPrime validates the UE's EAP-Response/AKA'-Challenge:
// AT_RES must equal XRES and AT_MAC must verify under K_aut
// (RFC 9048). On success it returns EAP-Success + K_SEAF.
func (h *Handlers) confirmEAPAKAPrime(w http.ResponseWriter, r *http.Request, authCtxId string, ctxRec *authCtxRecord, eapResp []byte) {
	success := false
	pkt, err := eapaka.Decode(eapResp)
	if err == nil && pkt.Subtype == eapaka.SubtypeChallenge {
		res := pkt.RES()
		mac := pkt.MAC()
		resOK := res != nil && subtle.ConstantTimeCompare(res, ctxRec.XRES) == 1
		macOK := false
		if mac != nil {
			// Recompute AT_MAC over the received packet with the MAC
			// field zeroed, keyed by K_aut (RFC 9048 §3.4.2).
			zeroed := append([]byte(nil), eapResp...)
			if off := eapaka.MACValueOffset(zeroed); off >= 0 {
				for i := off; i < off+16 && i < len(zeroed); i++ {
					zeroed[i] = 0
				}
				want := mmtcrypto.EAPAKAPrimeMAC(ctxRec.KAut, zeroed)
				macOK = subtle.ConstantTimeCompare(mac, want) == 1
			}
		}
		success = resOK && macOK
	}

	// One-shot: delete the context regardless of outcome.
	if err := h.state.DeleteRecord(r.Context(), udsfRealm, udsfStorage, authCtxId); err != nil &&
		!errors.Is(err, state.ErrNotFound) {
		h.logger.Warn("ausf: delete EAP AuthCtx", "supi", ctxRec.Supi, "err", err)
	}
	if err := h.udm.ConfirmAuth(r.Context(), ctxRec.Supi, ctxRec.SnName, h.id, success); err != nil {
		h.logger.Warn("ausf: ConfirmAuth to UDM failed", "supi", ctxRec.Supi, "err", err)
	}

	authResult := gen.AUTHENTICATIONSUCCESS
	// EAP-Success (code 3) / EAP-Failure (code 4) — RFC 3748 §4.2.
	eapCode := byte(eapaka.CodeSuccess)
	if !success {
		authResult = gen.AUTHENTICATIONFAILURE
		eapCode = eapaka.CodeFailure
	}
	eapOut := []byte{eapCode, pkt.Identifier, 0x00, 0x04}
	supi := common.Supi(ctxRec.Supi)
	resp := gen.ConfirmationDataResponse{
		AuthResult: authResult,
		Supi:       &supi,
		EapPayload: &eapOut,
	}
	if success {
		kseaf := append([]byte(nil), ctxRec.KSEAF...)
		resp.Kseaf = &kseaf
	}
	h.writeJSON(w, http.StatusOK, resp)
}
