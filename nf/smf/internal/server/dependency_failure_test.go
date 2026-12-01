package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	nas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	"github.com/makemytechnology/mmt-studio-core/infra/sbi"
	"github.com/makemytechnology/mmt-studio-core/nf/smf/internal/client"
)

type unavailableUDM struct{}

func (unavailableUDM) GetSmData(context.Context, string) ([]client.SmSubscription, error) {
	return nil, errors.New("subscription connection lost")
}

type unavailableNSACF struct{}

func (unavailableNSACF) UpdateNumOfPDUs(context.Context, string, int, common.Snssai, bool) (bool, error) {
	return false, errors.New("admission connection lost")
}

func TestEstablishmentDoesNotBypassUnavailableAuthority(t *testing.T) {
	for _, dependency := range []string{"udm", "nsacf"} {
		t.Run(dependency, func(t *testing.T) {
			// Deliberately nil allocation/policy/N4 dependencies: any
			// progress past the failed authority would panic, not pass.
			h := New(Config{DefaultQFI: 1}, nil, nil, nil, nil, nil, nil)
			if dependency == "udm" {
				h.WithSubscription(unavailableUDM{})
			} else {
				h.WithNSAC(unavailableNSACF{})
			}
			n1, err := (&nas.PDUSessionEstablishmentRequest{
				PDUSessionID: 1, PTI: 1,
				IntegrityProtectionMaximumDataRate: nas.MaxDataRatePerUEForUserPlaneIntegrity{MaxUL: 0xff, MaxDL: 0xff},
				PDUSessionType:                     &nas.PDUSessionType{Value: 1},
			}).Encode()
			if err != nil {
				t.Fatal(err)
			}
			metadata, err := json.Marshal(map[string]any{
				"supi": "imsi-001010000000001", "pduSessionId": 1, "dnn": "internet",
				"sNssai": map[string]any{"sst": 1}, "anType": "3GPP_ACCESS",
				"n1SmMsg": map[string]any{"contentId": "n1"},
			})
			if err != nil {
				t.Fatal(err)
			}
			ct, body, err := sbi.BuildRelated(metadata, []sbi.BinaryPart{{ContentID: "n1", ContentType: sbi.ContentType5GNAS, Body: n1}})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, "/sm-contexts", bytes.NewReader(body))
			req.Header.Set("Content-Type", ct)
			w := httptest.NewRecorder()
			Router(h).ServeHTTP(w, req)
			if w.Code != http.StatusServiceUnavailable {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
		})
	}
}
