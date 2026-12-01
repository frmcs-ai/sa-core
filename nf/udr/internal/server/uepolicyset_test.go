// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/makemytechnology/mmt-studio-core/nf/udr/internal/store"
)

type uePolicyStore struct {
	store.Storage
	raw []byte
}

func (s *uePolicyStore) GetUePolicySet(context.Context, string) ([]byte, error) {
	if s.raw == nil {
		return nil, store.ErrNotFound
	}
	return append([]byte(nil), s.raw...), nil
}

func (s *uePolicyStore) PutUePolicySet(_ context.Context, _ string, raw []byte) error {
	s.raw = append([]byte(nil), raw...)
	return nil
}

func TestUePolicySetPutAndGetPreserveStandardsDocument(t *testing.T) {
	st := &uePolicyStore{}
	router := Router(New(st, nil))
	path := "/policy-data/ues/imsi-310260000000001/ue-policy-set"
	body := []byte(`{"uePolicySections":{"section-a":{"uePolicySectionInfo":"AQID","upsi":"ECAwQFA="}}}`)

	put := httptest.NewRecorder()
	router.ServeHTTP(put, httptest.NewRequest(http.MethodPut, path, bytes.NewReader(body)))
	if put.Code != http.StatusNoContent {
		t.Fatalf("PUT status=%d body=%s", put.Code, put.Body)
	}

	get := httptest.NewRecorder()
	router.ServeHTTP(get, httptest.NewRequest(http.MethodGet, path, nil))
	if get.Code != http.StatusOK || !bytes.Equal(get.Body.Bytes(), body) {
		t.Fatalf("GET status=%d body=%s, want exact provisioned document", get.Code, get.Body)
	}
}

func TestUePolicySetRejectsNonObjectAndConfirmsAbsence(t *testing.T) {
	st := &uePolicyStore{}
	router := Router(New(st, nil))
	path := "/policy-data/ues/imsi-310260000000001/ue-policy-set"
	for _, body := range []string{"", "[]", "null", "not-json"} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodPut, path, bytes.NewBufferString(body)))
		if response.Code != http.StatusBadRequest {
			t.Fatalf("PUT %q status=%d, want 400", body, response.Code)
		}
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("absent GET status=%d, want 404", response.Code)
	}
}
