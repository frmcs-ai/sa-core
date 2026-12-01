// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package nausf

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/makemytechnology/mmt-studio-core/platform/sbihttp"
)

func TestAuthenticatePreservesProblemDetailsCause(t *testing.T) {
	srv := httptest.NewServer(sbihttp.H2C(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": http.StatusNotFound,
			"cause":  CauseUserNotFound,
			"detail": "subscriber is absent",
		})
	})))
	defer srv.Close()

	client, err := New(Config{Endpoint: srv.URL})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = client.Authenticate(context.Background(), "imsi-001010000000001", "5G:mnc001.mcc001.3gppnetwork.org")
	if err == nil {
		t.Fatal("Authenticate returned nil error")
	}
	if !IsProblemCause(err, CauseUserNotFound) {
		t.Fatalf("IsProblemCause(USER_NOT_FOUND)=false: %v", err)
	}
	var problem *ProblemError
	if !errors.As(err, &problem) {
		t.Fatalf("error type=%T, want *ProblemError", err)
	}
	if problem.StatusCode != http.StatusNotFound || problem.Cause != CauseUserNotFound {
		t.Fatalf("problem=%+v, want status=404 cause=%s", problem, CauseUserNotFound)
	}
}

func TestAuthenticateDoesNotInventCauseForMalformedProblem(t *testing.T) {
	srv := httptest.NewServer(sbihttp.H2C(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("not-json"))
	})))
	defer srv.Close()

	client, err := New(Config{Endpoint: srv.URL})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = client.Authenticate(context.Background(), "imsi-001010000000001", "5G:mnc001.mcc001.3gppnetwork.org")
	var problem *ProblemError
	if !errors.As(err, &problem) {
		t.Fatalf("error type=%T, want *ProblemError", err)
	}
	if problem.StatusCode != http.StatusInternalServerError || problem.Cause != "" {
		t.Fatalf("problem=%+v, want status=500 and empty cause", problem)
	}
}
