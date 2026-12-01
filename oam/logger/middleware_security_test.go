// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package logger

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestTraceMiddlewareLogsRouteNotSubscriberPath(t *testing.T) {
	output := &bytes.Buffer{}
	log := New(Config{
		Level: slog.LevelInfo, Service: "smsf", Salt: "test-salt", Out: output,
	})
	router := chi.NewRouter()
	router.Use(TraceMiddleware(log))
	router.Get("/subscribers/{supi}", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	rawSUPI := "001010000000001"
	request := httptest.NewRequest(http.MethodGet, "/subscribers/"+rawSUPI, nil)
	request.Header.Set(TraceHeader, strings.Repeat("x", 65))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)

	if strings.Contains(output.String(), rawSUPI) {
		t.Fatalf("raw subscriber path leaked: %s", output.String())
	}
	record := parseLine(t, output)
	if record["route"] != "/subscribers/{supi}" {
		t.Fatalf("route=%v, want registered route template", record["route"])
	}
	requestID := response.Header().Get(TraceHeader)
	if requestID == strings.Repeat("x", 65) || len(requestID) != 32 {
		t.Fatalf("invalid inbound request id was not replaced: %q", requestID)
	}
}
