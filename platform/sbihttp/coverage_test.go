// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package sbihttp_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestEverySSBIServerSpeaksH2C is the precondition for the client half
// defaulting on.
//
// TS 29.500 §5.2.1 requires HTTP/2 on service-based interfaces, so
// ClientEnabled() now returns true unless explicitly disabled. That is
// only safe because prior-knowledge h2c has NO negotiation step: the
// client writes the HTTP/2 preface immediately, and a server that is not
// wrapped reads it as a malformed HTTP/1.1 request. There is no
// automatic fallback — by then the body has been written and net/http
// will not rewind it.
//
// So a new NF that ships an SBI server without sbihttp.H2C does not
// merely miss an optimisation: it becomes unreachable from every other
// NF in the estate. This test fails that PR rather than the rig.
func TestEverySBIServerSpeaksH2C(t *testing.T) {
	// Walk up to the repo root from platform/sbihttp.
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	nfDir := filepath.Join(root, "nf")

	entries, err := os.ReadDir(nfDir)
	if err != nil {
		t.Skipf("no nf/ directory at %s: %v", nfDir, err)
	}

	var checked, missing []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		// httpcomp.go is where an NF builds its SBI listener. An NF
		// without one (the UPF, for instance) has no SBI server to wrap.
		p := filepath.Join(nfDir, e.Name(), "httpcomp.go")
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		checked = append(checked, e.Name())
		if !strings.Contains(string(b), "sbihttp.H2C(") {
			missing = append(missing, e.Name())
		}
	}

	if len(checked) == 0 {
		t.Skip("no NF httpcomp.go files found")
	}
	if len(missing) > 0 {
		t.Fatalf("SBI servers NOT wrapped in sbihttp.H2C: %s\n"+
			"  TS 29.500 §5.2.1 requires HTTP/2, and the client half now\n"+
			"  defaults ON. Prior-knowledge h2c has no fallback, so an\n"+
			"  unwrapped server is UNREACHABLE from every other NF.\n"+
			"  Wrap the handler: Handler: sbihttp.H2C(handler)",
			strings.Join(missing, ", "))
	}
	t.Logf("%d SBI servers wrapped in H2C", len(checked))
}
