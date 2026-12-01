// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package store

import "encoding/json"

// amDataWire is the persisted AccessAndMobilitySubscriptionData JSON
// shape from local TS 29.503 v19.5.0 clause 6.1.6.2.4 and TS 29.571.
// Keeping the JSONB document in this shape means BSS/OSS provisioning,
// Nudr_DataRepository, and Nudm_SDM all share one representation.
type amDataWire struct {
	SubscribedUEAMBR *struct {
		Uplink   string `json:"uplink"`
		Downlink string `json:"downlink"`
	} `json:"subscribedUeAmbr,omitempty"`
	NSSAI *struct {
		DefaultSingleNSSAIs []snssaiWire `json:"defaultSingleNssais,omitempty"`
		SingleNSSAIs        []snssaiWire `json:"singleNssais,omitempty"`
	} `json:"nssai,omitempty"`
}

type snssaiWire struct {
	SST int    `json:"sst"`
	SD  string `json:"sd,omitempty"`
}

// MarshalJSON persists the standardized subscription-data resource,
// rather than Go field names from the narrowed internal model.
func (d AmData) MarshalJSON() ([]byte, error) {
	var w amDataWire
	if d.UeAmbrUplink != "" || d.UeAmbrDownlink != "" {
		w.SubscribedUEAMBR = &struct {
			Uplink   string `json:"uplink"`
			Downlink string `json:"downlink"`
		}{Uplink: d.UeAmbrUplink, Downlink: d.UeAmbrDownlink}
	}
	if len(d.DefaultSnssais) > 0 || len(d.Snssais) > 0 {
		w.NSSAI = &struct {
			DefaultSingleNSSAIs []snssaiWire `json:"defaultSingleNssais,omitempty"`
			SingleNSSAIs        []snssaiWire `json:"singleNssais,omitempty"`
		}{
			DefaultSingleNSSAIs: toWireSnssais(d.DefaultSnssais),
			SingleNSSAIs:        toWireSnssais(d.Snssais),
		}
	}
	return json.Marshal(w)
}

// UnmarshalJSON accepts exactly the same standardized shape. Unknown
// attributes remain forward-compatible per the SBI JSON contract; no
// local default is synthesized for absent UE-AMBR or S-NSSAI data.
func (d *AmData) UnmarshalJSON(b []byte) error {
	var w amDataWire
	if err := json.Unmarshal(b, &w); err != nil {
		return err
	}
	*d = AmData{}
	if w.SubscribedUEAMBR != nil {
		d.UeAmbrUplink = w.SubscribedUEAMBR.Uplink
		d.UeAmbrDownlink = w.SubscribedUEAMBR.Downlink
	}
	if w.NSSAI != nil {
		d.DefaultSnssais = fromWireSnssais(w.NSSAI.DefaultSingleNSSAIs)
		d.Snssais = fromWireSnssais(w.NSSAI.SingleNSSAIs)
	}
	return nil
}

func toWireSnssais(in []Snssai) []snssaiWire {
	out := make([]snssaiWire, len(in))
	for i, s := range in {
		out[i] = snssaiWire{SST: s.Sst, SD: s.Sd}
	}
	return out
}

func fromWireSnssais(in []snssaiWire) []Snssai {
	out := make([]Snssai, len(in))
	for i, s := range in {
		out[i] = Snssai{Sst: s.SST, Sd: s.SD}
	}
	return out
}
