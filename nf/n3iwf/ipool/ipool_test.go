// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ipool

import (
	"net"
	"sync"
	"testing"
)

func TestPool_Allocate_RoundRobinThroughCIDR(t *testing.T) {
	p, err := New("10.0.0.0/24")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if got, want := p.Capacity(), 253; got != want {
		t.Errorf("Capacity = %d, want %d (256 - network - bcast - gateway)", got, want)
	}
	first, err := p.Allocate()
	if err != nil {
		t.Fatal(err)
	}
	// First host is gateway 10.0.0.1, so first allocation should be 10.0.0.2.
	if !first.Equal(net.IPv4(10, 0, 0, 2)) {
		t.Errorf("first allocation = %s, want 10.0.0.2 (skipping gateway 10.0.0.1)", first)
	}
	second, _ := p.Allocate()
	if !second.Equal(net.IPv4(10, 0, 0, 3)) {
		t.Errorf("second allocation = %s, want 10.0.0.3", second)
	}
	if p.Used() != 2 {
		t.Errorf("Used = %d, want 2", p.Used())
	}
}

func TestPool_Allocate_Exhaustion(t *testing.T) {
	p, _ := New("10.10.0.0/30") // network + 2 hosts + bcast; capacity = 1 after gateway
	if p.Capacity() != 1 {
		t.Fatalf("Capacity = %d, want 1 (/30 has 2 hosts; gateway eats one)", p.Capacity())
	}
	if _, err := p.Allocate(); err != nil {
		t.Fatalf("first Allocate: %v", err)
	}
	if _, err := p.Allocate(); err == nil {
		t.Error("Allocate succeeded past pool capacity")
	}
}

func TestPool_Release_FrontPutsBack(t *testing.T) {
	p, _ := New("10.20.0.0/30")
	ip, _ := p.Allocate()
	p.Release(ip)
	got, err := p.Allocate()
	if err != nil {
		t.Fatalf("Allocate after Release: %v", err)
	}
	if !got.Equal(ip) {
		t.Errorf("after Release+Allocate got %s, want re-issued %s", got, ip)
	}
}

func TestPool_New_RejectsBadInputs(t *testing.T) {
	cases := []string{
		"10.0.0.0",     // missing prefix
		"abc/16",       // not an IP
		"::/64",        // IPv6 — out of scope today
		"10.0.0.0/31",  // /31 has 2 addrs total — net + 1 host (gateway), 0 usable
		"10.0.0.0/32",  // single host = network only
	}
	for _, c := range cases {
		if _, err := New(c); err == nil {
			t.Errorf("New(%q) accepted malformed input", c)
		}
	}
}

func TestPool_Concurrent_AllocateUnique(t *testing.T) {
	p, _ := New("10.30.0.0/24") // capacity 253
	var wg sync.WaitGroup
	out := make(chan net.IP, 100)
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ip, err := p.Allocate()
			if err != nil {
				t.Errorf("Allocate: %v", err)
				return
			}
			out <- ip
		}()
	}
	wg.Wait()
	close(out)

	seen := make(map[string]bool)
	for ip := range out {
		if seen[ip.String()] {
			t.Errorf("duplicate allocation of %s — Pool not thread-safe", ip)
		}
		seen[ip.String()] = true
	}
}

func TestPool_Gateway(t *testing.T) {
	p, _ := New("192.168.5.0/24")
	if got := p.Gateway(); !got.Equal(net.IPv4(192, 168, 5, 1)) {
		t.Errorf("Gateway = %s, want 192.168.5.1", got)
	}
}
