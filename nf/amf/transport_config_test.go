package amf

import "testing"

func TestNGAPUnknownTransportFailsClosed(t *testing.T) {
	for _, kind := range []string{"stcp", "SCTP", "udp", " tcp"} {
		t.Run(kind, func(t *testing.T) {
			ln, err := buildNGAPListener(kind, "127.0.0.1:0")
			if ln != nil {
				_ = ln.Close()
				t.Fatal("invalid configuration created a listener")
			}
			if err == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
}
