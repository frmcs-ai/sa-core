// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

//go:build linux

package n2

import (
	"testing"
)

// TestSplitAMFAddr exercises the AMFAddr parser used by Dial.
func TestSplitAMFAddr(t *testing.T) {
	cases := []struct {
		in      string
		host    string
		port    int
		wantErr bool
	}{
		{"10.0.0.1", "10.0.0.1", 38412, false},       // bare IP
		{"10.0.0.1:38412", "10.0.0.1", 38412, false}, // explicit
		{"amf.local:99", "amf.local", 99, false},
		{"", "", 0, true},
		{"10.0.0.1:bogus", "", 0, true},
		{"10.0.0.1:0", "", 0, true},
		{"10.0.0.1:65536", "", 0, true},
	}
	for _, c := range cases {
		host, port, err := splitAMFAddr(c.in)
		if (err != nil) != c.wantErr {
			t.Errorf("%q: err = %v, wantErr = %v", c.in, err, c.wantErr)
			continue
		}
		if c.wantErr {
			continue
		}
		if host != c.host || port != c.port {
			t.Errorf("%q: got (%s, %d), want (%s, %d)",
				c.in, host, port, c.host, c.port)
		}
	}
}
