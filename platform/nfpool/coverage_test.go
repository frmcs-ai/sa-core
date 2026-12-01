// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package nfpool_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestEverySBIClientSelectsAnInstance fails the PR, not the rung.
//
// Every SBI client that builds a saturation.NewSBITransport is a
// consumer of some producer FLEET. Under h2c one connection carries
// every request, so a client that hands its transport straight to
// http.Client pins this pod to ONE producer pod for its lifetime —
// there is no per-request balancing left anywhere in the path, because
// kube-proxy only ever balanced connections.
//
// That is not a degradation anybody notices. Every gauge reads healthy;
// the producer fleet simply runs on a fraction of its replicas. It took
// scraping cumulative process_cpu_seconds per pod, by hand, to see that
// 8 SMF replicas were being served by 3 and a 3-replica UDR fleet was
// running 99.7% on one pod.
//
// So the invariant is mechanical: if a file constructs an SBI
// transport, it must also route through nfpool.Balance.
func TestEverySBIClientSelectsAnInstance(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}

	var checked, missing []string
	err = filepath.Walk(filepath.Join(root, "nf"),
		func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return nil //nolint:nilerr // a walk error skips that subtree
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			b, rErr := os.ReadFile(path)
			if rErr != nil {
				return nil
			}
			src := string(b)
			if !strings.Contains(src, "saturation.NewSBITransport(") {
				return nil
			}
			rel, _ := filepath.Rel(root, path)
			rel = filepath.ToSlash(rel)
			checked = append(checked, rel)
			if !strings.Contains(src, "nfpool.Balance(") {
				missing = append(missing, rel)
			}
			return nil
		})
	if err != nil {
		t.Fatalf("walk nf/: %v", err)
	}
	if len(checked) == 0 {
		t.Skip("no SBI clients found")
	}
	if len(missing) > 0 {
		t.Fatalf("SBI clients that do NOT select an NF instance: %s\n"+
			"  Under h2c a single connection carries every request, so this\n"+
			"  client pins its pod to ONE producer pod for the process\n"+
			"  lifetime. Measured cost: 8 SMF replicas reached by 3, a\n"+
			"  3-replica UDR fleet at 99.7%% on one pod, and every gauge\n"+
			"  reading healthy throughout.\n"+
			"  Fix: Transport: nfpool.Balance(cfg.NFPool, sbi.RoundTripper),\n"+
			"  and give the client a *nfpool.Pool built from\n"+
			"  nrfCli.PoolDiscoverer(target, requester).",
			strings.Join(missing, ", "))
	}
	t.Logf("%d SBI clients select an NF instance", len(checked))
}
