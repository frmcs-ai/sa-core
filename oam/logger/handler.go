// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package logger

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync"
)

// sensitiveKeys names log attribute keys whose values are subscriber
// identifiers or aliases for them. Matching is case-insensitive.
var sensitiveKeys = map[string]struct{}{
	"supi": {}, "imsi": {}, "imei": {}, "imeisv": {}, "msisdn": {},
	"guti": {}, "5g-guti": {}, "5g_guti": {}, "tmsi": {},
	"s-tmsi": {}, "5g-s-tmsi": {}, "pei": {}, "gpsi": {}, "suci": {},
	"subscriber": {}, "subscriber_id": {}, "subscriberid": {},
	"ue_id": {}, "ueid": {}, "phone_number": {}, "origin": {}, "destination": {},
}

var (
	// Labeled identifiers cover diagnostic text and error strings such as
	// "imsi=001010..." that cannot be protected by structured-key handling.
	labeledIdentifierPattern  = regexp.MustCompile(`(?i)\b(supi|imsi|imei|imeisv|msisdn|guti|tmsi|pei|gpsi|suci)\s*[:=]\s*([+a-z0-9][a-z0-9+._:-]{3,})`)
	prefixedIdentifierPattern = regexp.MustCompile(`(?i)\b(?:imsi|supi|suci|gpsi)-[a-z0-9._:-]{6,}\b`)
	// IMSI and IMEI are normally 15 digits. This catches legacy printf
	// calls that emit only the value, with no identifying label.
	longDigitIdentifierPattern = regexp.MustCompile(`\b[0-9]{14,16}\b`)

	processSaltOnce sync.Once
	processSalt     []byte
)

// redactionHandler wraps another slog.Handler. It attaches trace identity
// and protects subscriber identifiers in structured attributes, messages,
// and error strings before any sink or in-memory buffer sees the record.
type redactionHandler struct {
	inner slog.Handler
	mode  PIIMode
	salt  []byte
}

func newRedactionHandler(inner slog.Handler, mode PIIMode, salt string) *redactionHandler {
	key := []byte(salt)
	if len(key) == 0 {
		key = developmentProcessSalt()
	}
	return &redactionHandler{inner: inner, mode: mode, salt: append([]byte(nil), key...)}
}

func developmentProcessSalt() []byte {
	processSaltOnce.Do(func() {
		processSalt = make([]byte, 32)
		if _, err := rand.Read(processSalt); err != nil {
			panic(fmt.Errorf("logger: generate development PII salt: %w", err))
		}
	})
	return processSalt
}

func (h *redactionHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

func (h *redactionHandler) Handle(ctx context.Context, r slog.Record) error {
	traceID, hasTrace := TraceFromContext(ctx)
	hasRecordTrace := false
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "trace_id" {
			hasRecordTrace = true
		}
		return true
	})

	if h.mode == PIIFull && (!hasTrace || hasRecordTrace) {
		return h.inner.Handle(ctx, r)
	}

	message := r.Message
	if h.mode == PIIRedacted {
		message = h.redactText(message)
	}
	// Rebuild the record so transformation never mutates the caller's
	// pointer-shared slog.Record attribute storage.
	nr := slog.NewRecord(r.Time, r.Level, message, r.PC)
	if hasTrace && !hasRecordTrace {
		nr.AddAttrs(slog.String("trace_id", traceID))
	}
	r.Attrs(func(a slog.Attr) bool {
		nr.AddAttrs(h.transform(a))
		return true
	})
	return h.inner.Handle(ctx, nr)
}

func (h *redactionHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	transformed := make([]slog.Attr, len(attrs))
	for i, attr := range attrs {
		transformed[i] = h.transform(attr)
	}
	return &redactionHandler{inner: h.inner.WithAttrs(transformed), mode: h.mode, salt: h.salt}
}

func (h *redactionHandler) WithGroup(name string) slog.Handler {
	return &redactionHandler{inner: h.inner.WithGroup(name), mode: h.mode, salt: h.salt}
}

func (h *redactionHandler) transform(a slog.Attr) slog.Attr {
	if h.mode == PIIFull {
		return a
	}
	value := a.Value.Resolve()
	if value.Kind() == slog.KindGroup {
		members := value.Group()
		out := make([]any, 0, len(members))
		for _, sub := range members {
			out = append(out, h.transform(sub))
		}
		return slog.Group(a.Key, out...)
	}
	if _, sensitive := sensitiveKeys[strings.ToLower(a.Key)]; sensitive {
		return slog.String(a.Key, h.tokenize(fmt.Sprint(value.Any())))
	}
	switch value.Kind() {
	case slog.KindString:
		return slog.String(a.Key, h.redactText(value.String()))
	case slog.KindAny:
		if err, ok := value.Any().(error); ok {
			return slog.String(a.Key, h.redactText(err.Error()))
		}
	}
	return slog.Attr{Key: a.Key, Value: value}
}

func (h *redactionHandler) redactText(value string) string {
	if value == "" {
		return value
	}
	value = labeledIdentifierPattern.ReplaceAllStringFunc(value, func(match string) string {
		parts := labeledIdentifierPattern.FindStringSubmatch(match)
		if len(parts) != 3 {
			return "[redacted]"
		}
		return strings.ToLower(parts[1]) + "=" + h.tokenize(parts[2])
	})
	value = prefixedIdentifierPattern.ReplaceAllStringFunc(value, h.tokenize)
	return longDigitIdentifierPattern.ReplaceAllStringFunc(value, h.tokenize)
}

// tokenize returns a versioned 128-bit HMAC token. The longer token avoids
// collisions at national-scale subscriber counts while remaining compact.
func (h *redactionHandler) tokenize(value string) string {
	if value == "" {
		return ""
	}
	mac := hmac.New(sha256.New, h.salt)
	_, _ = mac.Write([]byte(value))
	return "red:v1:" + hex.EncodeToString(mac.Sum(nil)[:16])
}
