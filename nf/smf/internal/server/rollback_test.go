// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// THE LEAK THIS GUARDS.
//
// Every rollback in PostSmContexts undoes a resource the handler has
// already claimed: a UE IP, an NSAC slot, a PCF policy, an N4 session.
// They used to run on ctx = r.Context(), which is cancelled the moment
// the caller gives up -- and the caller giving up is PRECISELY when
// rollback is needed.
//
// Measured at 500 PDU establishments/s: the AMF's ~5s client timeout
// fired on 43% of them and the SMF was left holding 65,919 IP addresses
// against 25,811 active sessions. 40,108 leaked, one per timed-out
// establishment, so every later run started from a smaller pool and the
// core looked like it was degrading when it was leaking.
//
// The property under test is narrow and load-bearing: work handed the
// compensation context must still run after the request context is
// dead.
func TestCompensationSurvivesRequestCancellation(t *testing.T) {
	reqCtx, cancelReq := context.WithCancel(context.Background())

	// Exactly what the handler builds, and for the same reason.
	rbCtx, rbCancel := context.WithTimeout(
		context.WithoutCancel(reqCtx), rollbackTimeout)
	defer rbCancel()

	// The caller times out and goes away.
	cancelReq()

	if reqCtx.Err() == nil {
		t.Fatal("request context should be cancelled")
	}
	if err := rbCtx.Err(); err != nil {
		t.Fatalf("compensation context died with the request (%v) — "+
			"every rollback would fail instantly and leak its resource", err)
	}

	// And it must still be usable, not merely non-nil: a cleanup call
	// selecting on ctx.Done() has to block rather than return at once.
	select {
	case <-rbCtx.Done():
		t.Fatal("compensation context is already Done — rollback would no-op")
	case <-time.After(20 * time.Millisecond):
	}
}

// The detachment must not be unbounded: a compensation context that
// never expires leaks goroutines under sustained failure, which is the
// same failure mode one level up.
func TestCompensationContextIsBounded(t *testing.T) {
	if rollbackTimeout <= 0 {
		t.Fatal("rollbackTimeout must be positive")
	}
	if rollbackTimeout > 10*time.Second {
		t.Fatalf("rollbackTimeout %v is too long — under sustained failure "+
			"these accumulate", rollbackTimeout)
	}

	rbCtx, cancel := context.WithTimeout(
		context.WithoutCancel(context.Background()), 30*time.Millisecond)
	defer cancel()
	select {
	case <-rbCtx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("bounded compensation context never expired")
	}
}

// Guards the shape of the fix rather than its effect: if someone
// reintroduces the request context here, the tests above still pass
// because they test context semantics, not the call sites. This one
// fails.
func TestRollbackSitesDoNotUseTheRequestContext(t *testing.T) {
	src := readServerSource(t)
	for _, bad := range []string{
		"allocSel.Release(ctx,",
		"h.pcf.DeleteSMPolicy(ctx,",
		"DeleteSession(ctx,",
		"h.ipamFor(smCtx.UpfID).Release(ctx,",
		"UpdateNumOfPDUs(ctx, supi, psi, *create.SNssai, false)",
	} {
		if containsOutsideComment(src, bad) {
			t.Errorf("rollback still on the REQUEST context: %q\n"+
				"  a cancelled ctx makes it fail instantly and leak the resource; "+
				"use rbCtx", bad)
		}
	}
}

// readServerSource reads the handler source so a test can assert on the
// SHAPE of the code, not only its runtime behaviour.
func readServerSource(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatalf("read server.go: %v", err)
	}
	return string(b)
}

// containsOutsideComment ignores matches inside // comments, so the
// explanatory text above a fix does not fail the test that guards it.
func containsOutsideComment(src, needle string) bool {
	for _, line := range strings.Split(src, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") {
			continue
		}
		if strings.Contains(line, needle) {
			return true
		}
	}
	return false
}
