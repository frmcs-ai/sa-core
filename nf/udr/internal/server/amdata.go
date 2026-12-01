// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nudr_datarepository"
	"github.com/makemytechnology/mmt-studio-core/nf/udr/internal/store"
)

// QueryAmData implements TS 29.505 §5.2.3 — read Access and Mobility
// Subscription Data for a SUPI. The servingPlmnId is accepted for URL
// conformance; the Phase-1 store is single-PLMN and keys on SUPI only.
func (h *Handlers) QueryAmData(w http.ResponseWriter, r *http.Request, ueId common.Supi, _ string) {
	d, err := h.store.GetAmData(r.Context(), ueId)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "no am-data for "+ueId)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, "", err.Error())
		return
	}
	h.writeJSON(w, http.StatusOK, toGenAmData(d))
}

// CreateAmData implements TS 29.505 §5.2.2.2 — provision (upsert) the
// AM subscription data for a SUPI (operator/BSS write path).
func (h *Handlers) CreateAmData(w http.ResponseWriter, r *http.Request, ueId common.Supi, _ string) {
	defer func() { _, _ = io.Copy(io.Discard, r.Body); _ = r.Body.Close() }()

	var in gen.AccessAndMobilitySubscriptionData
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "decode AccessAndMobilitySubscriptionData: "+err.Error())
		return
	}
	// Validate the subscribed NSSAI before it becomes the source of truth,
	// so the UDR never stores a non-conformant slice for NSSF/AMF to read.
	if in.Nssai != nil {
		for _, grp := range []*[]common.Snssai{in.Nssai.DefaultSingleNssais, in.Nssai.SingleNssais} {
			if grp == nil {
				continue
			}
			for _, s := range *grp {
				if err := validateWireSnssai(s); err != nil {
					h.writeProblem(w, http.StatusBadRequest, causeBadParam, err.Error())
					return
				}
			}
		}
	}
	if err := h.store.PutAmData(r.Context(), ueId, fromGenAmData(in)); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, "", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// validateWireSnssai enforces the S-NSSAI encoding rules on the UDR write
// path so the operator/BSS cannot provision a non-conformant subscribed
// slice into the source of truth.
//
// TS 29.571 V19.6.0 §5.4.4.2 (Snssai): "sst" is an integer 0..255; "sd" is
// a 3-octet string (pattern "^[A-Fa-f0-9]{6}$") that "shall be absent if no
// SD value is associated with the SST".
//
// TS 23.003 V19.6.0 §28.4.2: "The SD field has a reserved value 'no SD
// value associated with the SST' defined as hexadecimal FFFFFF. In certain
// protocols, the SD field is not included to indicate that no SD value is
// associated with the SST." — no-SD is expressed by OMITTING sd, so the
// reserved value FFFFFF is never a valid stored SD.
func validateWireSnssai(s common.Snssai) error {
	if s.Sst < 0 || s.Sst > 255 {
		return fmt.Errorf("snssai sst=%d out of range 0..255", s.Sst)
	}
	if s.Sd == nil {
		return nil // no-SD: sd absent (TS 23.003 §28.4.2)
	}
	sd := strings.ToLower(strings.TrimSpace(*s.Sd))
	if len(sd) != 6 {
		return fmt.Errorf("snssai sd %q must be 6 hex digits (TS 29.571 §5.4.4.2)", *s.Sd)
	}
	if _, err := strconv.ParseUint(sd, 16, 24); err != nil {
		return fmt.Errorf("snssai sd %q is not hexadecimal (TS 29.571 §5.4.4.2)", *s.Sd)
	}
	if sd == "ffffff" {
		return fmt.Errorf("snssai sd FFFFFF is the reserved no-SD value; omit sd to mean no-SD (TS 23.003 §28.4.2)")
	}
	return nil
}

// --- type translation (store <-> generated Nudm_SDM types) ---

func toGenAmData(d store.AmData) gen.AccessAndMobilitySubscriptionData {
	out := gen.AccessAndMobilitySubscriptionData{}
	if d.UeAmbrUplink != "" || d.UeAmbrDownlink != "" {
		out.SubscribedUeAmbr = &common.Ambr{Uplink: d.UeAmbrUplink, Downlink: d.UeAmbrDownlink}
	}
	if len(d.DefaultSnssais) > 0 || len(d.Snssais) > 0 {
		n := &gen.Nssai{}
		if v := toGenSnssais(d.DefaultSnssais); v != nil {
			n.DefaultSingleNssais = v
		}
		if v := toGenSnssais(d.Snssais); v != nil {
			n.SingleNssais = v
		}
		out.Nssai = n
	}
	return out
}

func toGenSnssais(in []store.Snssai) *[]common.Snssai {
	if len(in) == 0 {
		return nil
	}
	out := make([]common.Snssai, len(in))
	for i, s := range in {
		out[i] = common.Snssai{Sst: s.Sst}
		if s.Sd != "" {
			sd := s.Sd
			out[i].Sd = &sd
		}
	}
	return &out
}

func fromGenAmData(in gen.AccessAndMobilitySubscriptionData) store.AmData {
	var d store.AmData
	if in.SubscribedUeAmbr != nil {
		d.UeAmbrUplink = in.SubscribedUeAmbr.Uplink
		d.UeAmbrDownlink = in.SubscribedUeAmbr.Downlink
	}
	if in.Nssai != nil {
		d.DefaultSnssais = fromGenSnssais(in.Nssai.DefaultSingleNssais)
		d.Snssais = fromGenSnssais(in.Nssai.SingleNssais)
	}
	return d
}

func fromGenSnssais(in *[]common.Snssai) []store.Snssai {
	if in == nil {
		return nil
	}
	out := make([]store.Snssai, len(*in))
	for i, s := range *in {
		out[i] = store.Snssai{Sst: s.Sst}
		if s.Sd != nil {
			out[i].Sd = *s.Sd
		}
	}
	return out
}
