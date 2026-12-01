package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/makemytechnology/mmt-studio-core/nf/udr/internal/store"
)

type provisioningStore struct {
	store.Storage
	supi, dataset string
	err           error
}

func (s *provisioningStore) DeleteProvisionedData(_ context.Context, supi, dataset string) error {
	s.supi, s.dataset = supi, dataset
	return s.err
}

func TestProvisioningDeleteGeneratedRoute(t *testing.T) {
	for _, dataset := range []string{"authentication-subscription", "am-data", "smf-selection-subscription-data", "sm-data"} {
		t.Run(dataset, func(t *testing.T) {
			st := &provisioningStore{}
			router := Router(New(st, nil))
			for i := 0; i < 2; i++ {
				w := httptest.NewRecorder()
				router.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/oam/subscription-data/imsi-001010000000001/"+dataset, nil))
				if w.Code != http.StatusNoContent || w.Body.Len() != 0 {
					t.Fatalf("delete status=%d body=%s", w.Code, w.Body)
				}
				if st.supi != "imsi-001010000000001" || st.dataset != dataset {
					t.Fatalf("wrong scope: %s %s", st.supi, st.dataset)
				}
			}
		})
	}
}

func TestProvisioningDeleteRejectsUnknownScopeAndStorageFailure(t *testing.T) {
	for _, path := range []string{"/oam/subscription-data/all/am-data", "/oam/subscription-data/imsi-00101/all"} {
		st := &provisioningStore{}
		w := httptest.NewRecorder()
		Router(New(st, nil)).ServeHTTP(w, httptest.NewRequest(http.MethodDelete, path, nil))
		if w.Code != http.StatusBadRequest || st.supi != "" {
			t.Fatalf("invalid delete reached storage: status=%d supi=%s", w.Code, st.supi)
		}
	}
	st := &provisioningStore{err: errors.New("database unavailable")}
	w := httptest.NewRecorder()
	Router(New(st, nil)).ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/oam/subscription-data/imsi-001010000000001/am-data", nil))
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("storage error reported as %d", w.Code)
	}
}
