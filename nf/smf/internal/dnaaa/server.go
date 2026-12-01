// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Reference DN-AAA server — the test-side EAP server peer for the
// SMF's secondary authentication (the repo's pattern for external
// peers is in-test fakes; this one carries a real EAP state machine,
// so it lives here as an http.Handler that tests mount with
// httptest.NewServer). It speaks the same HTTP/JSON adapter protocol
// as Client (see client.go for the stand-in honesty note) and
// implements EAP MD5-Challenge (RFC 3748 §5.4) as its built-in
// method — the smallest method every EAP server implementation MUST
// support (§5.4: "EAP peer and EAP server implementations MUST
// support the MD5-Challenge mechanism").
//
// Not wired into any production binary: cmd/smf only ever holds the
// Client side; the DN operator owns the real AAA.
package dnaaa

import (
	"crypto/hmac"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
)

// ServerConfig configures the reference DN-AAA.
type ServerConfig struct {
	// Users maps identity (the SUPI the SMF forwards) → shared
	// MD5-Challenge secret. Unknown identities fail authentication.
	Users map[string]string
	// AuthorizationData is returned with every SUCCESS (TS 33.501
	// §11.1.2 step 13 "additional authorization information").
	AuthorizationData map[string]string
	// Rounds is the number of MD5-Challenge rounds to run before
	// concluding (≥1; default 1). >1 exercises the multi-round EAP
	// loop of TS 24.501 §6.3.1.1 ("several rounds of exchange").
	Rounds int
	Logger *slog.Logger
}

// Server is the reference DN-AAA http.Handler.
type Server struct {
	cfg ServerConfig
	mux *http.ServeMux

	mu       sync.Mutex
	sessions map[string]*serverSession
	nextID   int
}

// serverSession is one in-progress EAP conversation.
type serverSession struct {
	identity   string
	secret     string
	known      bool
	identifier uint8
	challenge  []byte
	round      int
}

// NewServer constructs the reference DN-AAA.
func NewServer(cfg ServerConfig) *Server {
	if cfg.Rounds < 1 {
		cfg.Rounds = 1
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	s := &Server{cfg: cfg, sessions: map[string]*serverSession{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /dn-aaa/v1/sessions", s.handleStart)
	mux.HandleFunc("POST /dn-aaa/v1/sessions/{id}/eap", s.handleExchange)
	s.mux = mux
	return s
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.mux.ServeHTTP(w, r) }

// handleStart opens a session and issues the first EAP-Request/
// MD5-Challenge. An unknown identity is still challenged (an EAP
// server does not reveal identity validity before the method runs);
// verification fails at the response.
func (s *Server) handleStart(w http.ResponseWriter, r *http.Request) {
	var req startRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, "decode: "+err.Error(), http.StatusBadRequest)
		return
	}
	if req.Supi == "" || req.Dnn == "" {
		http.Error(w, "supi and dnn required", http.StatusBadRequest)
		return
	}
	secret, known := s.cfg.Users[req.Supi]

	s.mu.Lock()
	s.nextID++
	id := fmt.Sprintf("aaa-%d", s.nextID)
	sess := &serverSession{identity: req.Supi, secret: secret, known: known, identifier: 1, round: 1}
	sess.challenge = newChallenge()
	s.sessions[id] = sess
	s.mu.Unlock()

	s.cfg.Logger.Info("dnaaa: EAP conversation started",
		"session", id, "dnn", req.Dnn, "ueIpv4", req.UeIpv4)
	writeJSON(w, http.StatusCreated, exchangeResponse{
		SessionID:  id,
		Result:     ResultChallenge,
		EapMessage: MD5ChallengeRequest(sess.identifier, sess.challenge, "mmt-dn-aaa"),
	})
}

// handleExchange verifies one EAP-Response/MD5-Challenge round and
// either issues the next challenge round, EAP-Success (with the
// configured authorization data) or EAP-Failure.
func (s *Server) handleExchange(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req exchangeRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, "decode: "+err.Error(), http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	sess, ok := s.sessions[id]
	s.mu.Unlock()
	if !ok {
		http.Error(w, "unknown session "+id, http.StatusNotFound)
		return
	}

	pkt, err := Decode(req.EapMessage)
	valid := err == nil && sess.known &&
		pkt.Code == CodeResponse &&
		pkt.Identifier == sess.identifier &&
		pkt.Type == TypeMD5Challenge
	if valid {
		value, _, perr := ParseMD5TypeData(pkt.TypeData)
		want := MD5ChallengeValue(sess.identifier, sess.secret, sess.challenge)
		valid = perr == nil && hmac.Equal(value, want)
	}

	switch {
	case !valid:
		// RFC 3748 §4.2: the Identifier of the Failure matches the
		// last valid round's; the conversation is over.
		s.mu.Lock()
		delete(s.sessions, id)
		s.mu.Unlock()
		s.cfg.Logger.Warn("dnaaa: EAP authentication failed", "session", id)
		writeJSON(w, http.StatusOK, exchangeResponse{
			Result:     ResultFailure,
			EapMessage: Failure(sess.identifier),
		})

	case sess.round < s.cfg.Rounds:
		// Another MD5-Challenge round; a fresh Identifier per
		// RFC 3748 §4.1 (new Request ⇒ new Identifier).
		s.mu.Lock()
		sess.round++
		sess.identifier++
		sess.challenge = newChallenge()
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, exchangeResponse{
			Result:     ResultChallenge,
			EapMessage: MD5ChallengeRequest(sess.identifier, sess.challenge, "mmt-dn-aaa"),
		})

	default:
		s.mu.Lock()
		delete(s.sessions, id)
		s.mu.Unlock()
		s.cfg.Logger.Info("dnaaa: EAP authentication succeeded", "session", id)
		writeJSON(w, http.StatusOK, exchangeResponse{
			Result:            ResultSuccess,
			EapMessage:        Success(sess.identifier),
			AuthorizationData: s.cfg.AuthorizationData,
		})
	}
}

func newChallenge() []byte {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return b
}

func writeJSON(w http.ResponseWriter, status int, body exchangeResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
