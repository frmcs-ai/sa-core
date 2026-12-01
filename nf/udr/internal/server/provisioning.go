// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package server

import (
	"net/http"
	"regexp"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nudr_datarepository"
	"github.com/makemytechnology/mmt-studio-core/nf/udr/internal/store"
)

var fixtureSUPI = regexp.MustCompile(`^imsi-[0-9]{5,15}$`)

// DeleteProvisionedSubscriptionData is product OAM, not standard Nudr.
// Contract: docs/testing/subscriber-fixture-lifecycle.md (v1).
func (h *Handlers) DeleteProvisionedSubscriptionData(w http.ResponseWriter, r *http.Request, ueID common.Supi, dataset gen.DeleteProvisionedSubscriptionDataParamsDataset) {
	if !fixtureSUPI.MatchString(ueID) {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "invalid fixture SUPI")
		return
	}
	switch string(dataset) {
	case "authentication-subscription", "am-data", "smf-selection-subscription-data", "sm-data":
	default:
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "unknown provisioning dataset")
		return
	}
	deleter, ok := h.store.(store.ProvisioningDeleter)
	if !ok {
		h.writeProblem(w, http.StatusNotImplemented, "", "storage does not support provisioning cleanup")
		return
	}
	if err := deleter.DeleteProvisionedData(r.Context(), ueID, string(dataset)); err != nil {
		h.logger.Error("subscriber cleanup failed", "supi", ueID, "dataset", dataset, "error", err)
		h.writeProblem(w, http.StatusInternalServerError, "", "provisioning cleanup failed")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
