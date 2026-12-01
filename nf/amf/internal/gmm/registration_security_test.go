package gmm

import "testing"

func TestSelectNASAlgorithmsUsesOperatorOrderAndUECapability(t *testing.T) {
	// TS 24.501 §9.11.3.54 contents: EA0/1/2 and IA1/2.
	intAlg, encAlg, err := selectNASAlgorithms(
		[]byte{0xE0, 0x60},
		[]uint8{AlgIDNIA2},
		[]uint8{AlgIDNEA2, AlgIDNEA0},
	)
	if err != nil {
		t.Fatalf("select: %v", err)
	}
	if intAlg != AlgIDNIA2 || encAlg != AlgIDNEA2 {
		t.Fatalf("selected NIA%d/NEA%d, want NIA2/NEA2", intAlg, encAlg)
	}
}

func TestSelectNASAlgorithmsFailsClosed(t *testing.T) {
	tests := []struct {
		name          string
		cap           []byte
		integ, cipher []uint8
	}{
		{name: "missing capability", cap: nil, integ: []uint8{2}, cipher: []uint8{2}},
		{name: "missing operator policy", cap: []byte{0xE0, 0x60}},
		{name: "integrity mismatch", cap: []byte{0xE0, 0x40}, integ: []uint8{2}, cipher: []uint8{2}},
		{name: "cipher mismatch", cap: []byte{0xC0, 0x60}, integ: []uint8{2}, cipher: []uint8{2}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := selectNASAlgorithms(tc.cap, tc.integ, tc.cipher); err == nil {
				t.Fatal("selection succeeded")
			}
		})
	}
}
