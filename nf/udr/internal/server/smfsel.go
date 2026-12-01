// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nudr_datarepository"
	"github.com/makemytechnology/mmt-studio-core/nf/udr/internal/store"
)

// QuerySmfSelData implements TS 29.505 §5.2.4 — read SMF Selection
// Subscription Data for a SUPI.
func (h *Handlers) QuerySmfSelData(w http.ResponseWriter, r *http.Request, ueId common.Supi, _ string) {
	d, err := h.store.GetSmfSelData(r.Context(), ueId)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "no smf-selection data for "+ueId)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, "", err.Error())
		return
	}
	h.writeJSON(w, http.StatusOK, toGenSmfSel(d))
}

// CreateSmfSelData implements TS 29.505 §5.2.2.2 — provision (upsert).
func (h *Handlers) CreateSmfSelData(w http.ResponseWriter, r *http.Request, ueId common.Supi, _ string) {
	defer func() { _, _ = io.Copy(io.Discard, r.Body); _ = r.Body.Close() }()

	var in gen.SmfSelectionSubscriptionData
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "decode SmfSelectionSubscriptionData: "+err.Error())
		return
	}
	if err := h.store.PutSmfSelData(r.Context(), ueId, fromGenSmfSel(in)); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, "", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func toGenSmfSel(d store.SmfSelData) gen.SmfSelectionSubscriptionData {
	if len(d.SnssaiInfos) == 0 {
		return gen.SmfSelectionSubscriptionData{}
	}
	infos := make(map[string]gen.SnssaiInfo, len(d.SnssaiInfos))
	for key, dnns := range d.SnssaiInfos {
		list := make([]gen.DnnInfo, len(dnns))
		for i, di := range dnns {
			list[i] = gen.DnnInfo{Dnn: di.Dnn}
			if di.Default {
				def := true
				list[i].DefaultDnnIndicator = &def
			}
		}
		infos[key] = gen.SnssaiInfo{DnnInfos: &list}
	}
	return gen.SmfSelectionSubscriptionData{SubscribedSnssaiInfos: &infos}
}

func fromGenSmfSel(in gen.SmfSelectionSubscriptionData) store.SmfSelData {
	var d store.SmfSelData
	if in.SubscribedSnssaiInfos == nil {
		return d
	}
	d.SnssaiInfos = make(map[string][]store.DnnInfo, len(*in.SubscribedSnssaiInfos))
	for key, info := range *in.SubscribedSnssaiInfos {
		var dnns []store.DnnInfo
		if info.DnnInfos != nil {
			dnns = make([]store.DnnInfo, len(*info.DnnInfos))
			for i, di := range *info.DnnInfos {
				dnns[i] = store.DnnInfo{Dnn: di.Dnn}
				if di.DefaultDnnIndicator != nil {
					dnns[i].Default = *di.DefaultDnnIndicator
				}
			}
		}
		d.SnssaiInfos[key] = dnns
	}
	return d
}
