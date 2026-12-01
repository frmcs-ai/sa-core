// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package amf

import (
	"testing"

	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/ngap"
)

func TestParseTNLEndpoints(t *testing.T) {
	eps, err := parseTNLEndpoints("10.20.30.40;both;200, 2001:db8::5;non-ue;10 ,10.0.0.9")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(eps) != 3 {
		t.Fatalf("got %d endpoints, want 3", len(eps))
	}
	if eps[0].IP.String() != "10.20.30.40" ||
		eps[0].Usage != ngap.TNLUsageBoth || eps[0].Weight != 200 {
		t.Errorf("entry 0 = %+v", eps[0])
	}
	// IPv6 literals contain colons — which is why fields are ;-separated.
	if eps[1].IP.String() != "2001:db8::5" ||
		eps[1].Usage != ngap.TNLUsageNonUE || eps[1].Weight != 10 {
		t.Errorf("entry 1 = %+v", eps[1])
	}
	// Bare IP: usage stays unset so the optional IE is omitted, not
	// silently encoded as "ue" (which is ASN.1 value 0).
	if eps[2].Usage != ngap.TNLUsageUnset || eps[2].Weight != 0 {
		t.Errorf("entry 2 = %+v, want unset usage and zero weight", eps[2])
	}
}

func TestParseTNLEndpointsRejectsBadInput(t *testing.T) {
	for _, bad := range []string{
		"not-an-ip",
		"10.0.0.1;sideways",     // unknown usage
		"10.0.0.1;both;300",     // weight > 255
		"10.0.0.1;both;1;extra", // too many fields
		"  ",                    // nothing parsed
	} {
		if _, err := parseTNLEndpoints(bad); err == nil {
			t.Errorf("parseTNLEndpoints(%q): want error", bad)
		}
	}
}
