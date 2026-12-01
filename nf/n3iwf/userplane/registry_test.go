// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package userplane

import (
	"crypto/rand"
	"sync"
	"testing"
)

func newBridgeFor(t *testing.T, spiIn, spiOut, teidUp, teidDown uint32) *Bridge {
	t.Helper()
	keys := make([][]byte, 4)
	for i := range keys {
		keys[i] = make([]byte, 32)
		rand.Read(keys[i])
	}
	b, err := NewBridge(spiIn, spiOut, keys[0], keys[1], keys[2], keys[3], teidUp, teidDown)
	if err != nil {
		t.Fatalf("NewBridge: %v", err)
	}
	return b
}

func TestRegistry_AddLookup(t *testing.T) {
	r := NewRegistry()
	b := newBridgeFor(t, 0xAA, 0xBB, 0xCC, 0xDD)
	if err := r.Add(b); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if got := r.LookupBySPI(0xAA); got != b {
		t.Errorf("LookupBySPI miss: got %v, want %v", got, b)
	}
	if got := r.LookupByTEID(0xDD); got != b {
		t.Errorf("LookupByTEID miss: got %v, want %v", got, b)
	}
	if got := r.LookupBySPI(0xBB); got != nil {
		t.Errorf("LookupBySPI on outbound SPI returned %v, want nil", got)
	}
}

func TestRegistry_Remove(t *testing.T) {
	r := NewRegistry()
	b := newBridgeFor(t, 1, 2, 3, 4)
	r.Add(b)
	r.Remove(b)
	if got := r.LookupBySPI(1); got != nil {
		t.Errorf("LookupBySPI after Remove: got %v, want nil", got)
	}
	if got := r.LookupByTEID(4); got != nil {
		t.Errorf("LookupByTEID after Remove: got %v, want nil", got)
	}
}

func TestRegistry_DuplicateSPI_RejectsAdd(t *testing.T) {
	r := NewRegistry()
	a := newBridgeFor(t, 100, 200, 300, 400)
	b := newBridgeFor(t, 100 /* same in-SPI */, 999, 998, 997)
	if err := r.Add(a); err != nil {
		t.Fatal(err)
	}
	if err := r.Add(b); err == nil {
		t.Fatal("Add allowed colliding SPI — must fail per package doc")
	}
}

func TestRegistry_ConcurrentAddLookup(t *testing.T) {
	r := NewRegistry()
	var wg sync.WaitGroup
	for i := uint32(1); i <= 50; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			b := newBridgeFor(t, i, i+1000, i+2000, i+3000)
			if err := r.Add(b); err != nil {
				t.Errorf("Add(%d): %v", i, err)
			}
			if got := r.LookupBySPI(i); got != b {
				t.Errorf("LookupBySPI(%d) miss", i)
			}
		}()
	}
	wg.Wait()
}

func TestIsIKE_FourZerosTrue(t *testing.T) {
	if !IsIKE([]byte{0, 0, 0, 0, 0xDE, 0xAD}) {
		t.Error("IsIKE: 4 leading zeros should be IKE")
	}
	if IsIKE([]byte{0xAA, 0, 0, 0, 0xDE}) {
		t.Error("IsIKE: non-zero first octet must be ESP not IKE")
	}
	if IsIKE([]byte{0, 0, 0}) {
		t.Error("IsIKE: <4 octets cannot be claimed as IKE")
	}
}

func TestPeekESPSPI(t *testing.T) {
	spi, err := PeekESPSPI([]byte{0xCA, 0xFE, 0xBA, 0xBE, 0x99})
	if err != nil {
		t.Fatal(err)
	}
	if spi != 0xCAFEBABE {
		t.Errorf("got %x, want CAFEBABE", spi)
	}
	if _, err := PeekESPSPI([]byte{1, 2, 3}); err == nil {
		t.Error("PeekESPSPI accepted 3-byte payload")
	}
}
