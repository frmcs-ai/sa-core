// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package speccheck

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveDocFindsNestedLogicalSuffix(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "specs", "3gpp", "access-mobility")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(dir, "ts_124501v190602p__NAS-5GS-Protocol.pdf")
	if err := os.WriteFile(want, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := resolveDoc(root, []string{"specs/3gpp/ts_124501v*p.pdf"})
	if got != want {
		t.Fatalf("resolveDoc = %q, want %q", got, want)
	}
}

func TestExtractTextUsesAvailableLocalPDFReader(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clause.pdf")
	if err := os.WriteFile(path, minimalPDF("5.5.1 Test clause"), 0o600); err != nil {
		t.Fatal(err)
	}
	text, err := extractText(path)
	if err != nil {
		t.Fatalf("extractText: %v", err)
	}
	if !strings.Contains(text, "5.5.1 Test clause") {
		t.Fatalf("extracted text %q does not contain fixture clause", text)
	}
}

func TestScanSkipsTransientTrees(t *testing.T) {
	root := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("nf/live.go", "// TS 24.501 §5.5.1\n")
	write("build/generated.go", "// TS 24.501 §5.5.2\n")
	write(".git/ignored.go", "// TS 24.501 §5.5.3\n")
	cites, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(cites) != 1 || cites[0].Section != "5.5.1" {
		t.Fatalf("Scan() = %#v, want only live citation", cites)
	}
}

func TestPDFCacheMemoizesExtractionFailure(t *testing.T) {
	cache := newCache()
	missing := filepath.Join(t.TempDir(), "missing.pdf")
	for range 2 {
		if _, err := cache.sections(missing); err == nil {
			t.Fatal("sections() accepted a missing PDF")
		}
	}
	if len(cache.errors) != 1 {
		t.Fatalf("cached errors = %d, want 1", len(cache.errors))
	}
}

func TestStrictGapDocumentsHaveMappings(t *testing.T) {
	for _, doc := range []string{"RFC 4187", "TS 23.247", "TS 23.540", "TS 24.526", "TS 28.552", "TS 29.552", "TS 38.414"} {
		if _, ok := docMap[doc]; !ok {
			t.Fatalf("docMap is missing %s", doc)
		}
	}
}

func TestStrictGapCitationsVerifyAgainstLocalCorpus(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	targets := map[string]bool{"RFC 4187": true, "TS 23.247": true, "TS 23.540": true,
		"TS 24.526": true, "TS 28.552": true, "TS 29.552": true, "TS 38.414": true}
	all, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	var selected []Citation
	seen := make(map[string]bool)
	for _, citation := range all {
		if targets[citation.Doc] {
			selected = append(selected, citation)
			seen[citation.Doc] = true
		}
	}
	if len(seen) != len(targets) {
		t.Fatalf("scan found gap citations for %v, want every target", seen)
	}
	results, err := Verify(root, selected)
	if err != nil {
		t.Fatal(err)
	}
	for _, result := range results {
		if result.Status != StatusVerified {
			t.Errorf("%s §%s = %v: %s", result.Citation.Doc, result.Citation.Section, result.Status, result.Detail)
		}
	}
}

func minimalPDF(text string) []byte {
	objects := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 100] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
	}
	stream := "BT /F1 12 Tf 20 60 Td (" + text + ") Tj ET"
	objects = append(objects, fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(stream), stream))
	var b strings.Builder
	b.WriteString("%PDF-1.4\n")
	offsets := []int{0}
	for i, object := range objects {
		offsets = append(offsets, b.Len())
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, object)
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objects)+1)
	for _, offset := range offsets[1:] {
		fmt.Fprintf(&b, "%010d 00000 n \n", offset)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objects)+1, xref)
	return []byte(b.String())
}
