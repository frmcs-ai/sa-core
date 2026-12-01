// Package main is the speccheck CLI — a thin wrapper around tools/speccheck.
//
// Default operation: scan internal/, cmd/, pkg/ for spec citations,
// verify each against the local PDFs under specs/3gpp/ and specs/ietf/,
// print a per-status summary, and exit non-zero if any MISSING citation
// is found. Set SPECCHECK_STRICT=1 to additionally fail on UNLOADED
// (no local PDF mapped) — the gate we run in CI once all referenced
// PDFs are loaded.
//
// Usage:
//
//	speccheck                 # default scan from cwd
//	speccheck path/to/root    # scan a different root
//	SPECCHECK_STRICT=1 speccheck  # strict mode (fail on UNLOADED too)
package main

import (
	"fmt"
	"os"
	"time"

	"github.com/makemytechnology/mmt-studio-core/tools/speccheck"
)

func main() {
	root := "."
	if len(os.Args) > 1 {
		root = os.Args[1]
	}
	strict := os.Getenv("SPECCHECK_STRICT") == "1"

	started := time.Now()
	cites, err := speccheck.Scan(root)
	if err != nil {
		fmt.Fprintf(os.Stderr, "speccheck: scan: %v\n", err)
		os.Exit(2)
	}
	if os.Getenv("SPECCHECK_PROGRESS") == "1" {
		fmt.Fprintf(os.Stderr, "speccheck: scanned %d citations in %s\n", len(cites), time.Since(started).Round(time.Millisecond))
	}
	started = time.Now()
	results, err := speccheck.Verify(root, cites)
	if err != nil {
		fmt.Fprintf(os.Stderr, "speccheck: verify: %v\n", err)
		os.Exit(2)
	}
	if os.Getenv("SPECCHECK_PROGRESS") == "1" {
		fmt.Fprintf(os.Stderr, "speccheck: verified %d citations in %s\n", len(results), time.Since(started).Round(time.Millisecond))
	}
	verified, missing, unloaded := speccheck.Report(os.Stdout, results)
	_ = verified
	if missing > 0 {
		os.Exit(1)
	}
	if strict && unloaded > 0 {
		fmt.Fprintln(os.Stderr, "speccheck: SPECCHECK_STRICT=1 set; failing on UNLOADED")
		os.Exit(1)
	}
}
