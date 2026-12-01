package server

import (
	"net/http"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nudsf_datarepository"
)

// GetServiceIdentity is the generated MMT product OAM operation declared in
// TS29598_Nudsf_DataRepository.yaml, not a 3GPP TS 29.598 operation. A tester
// first verifies this positive identity before treating record 404s as absence.
// It exposes no subscriber data and does not mutate or bypass the storage API.
func (h *Handlers) GetServiceIdentity(w http.ResponseWriter, _ *http.Request) {
	h.writeJSON(w, http.StatusOK, gen.UDSFServiceIdentity{
		Contract:     gen.MmtUdsfIdentityV1,
		Service:      gen.MmtUdsf,
		Api:          gen.NudsfDrv1,
		Capabilities: []gen.UDSFServiceIdentityCapabilities{gen.RecordRead, gen.FixtureContextReadback},
	})
}
