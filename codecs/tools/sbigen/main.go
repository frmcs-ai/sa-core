// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// sbigen is a 3GPP SBI OpenAPI -> Go codegen driver.
//
// Walks an OpenAPI YAML source directory, invokes oapi-codegen for each
// file, and writes the result under an output directory. Cross-file $refs
// are resolved via per-file `--import-mapping`: only the YAMLs that a given
// file actually references get listed, because oapi-codegen v2.7 emits an
// `externalRefN` import for every map entry — unused ones break the build,
// and a self-entry causes an import cycle.
//
// Naming convention: filename "TS29510_Nnrf_NFManagement.yaml" -> package
// "nnrf_nfmanagement" -> output "<output>/nnrf_nfmanagement/sbi.gen.go".
// Files lacking the leading "N" in the second token (e.g.
// "TS29571_CommonData.yaml") are treated as schema-only and generated
// once into <output>/<common-package>/.
//
// Usage:
//
//	sbigen --module github.com/example/proj
//	sbigen --module github.com/example/proj --api api/openapi --output internal/gen
package main

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/spf13/cobra"
)

// refRe finds every cross-file $ref like `TS29571_CommonData.yaml#/...`.
// Used to compute a *minimal* per-file import-mapping.
var refRe = regexp.MustCompile(`(TS\d+_[A-Za-z0-9_]+\.ya?ml)`)

// nameRe matches NF service-file names: TSnnnnn_Nxxx_Yyy.yaml. Files
// lacking the leading "N" in the second token (e.g. TS29571_CommonData.yaml)
// are schema-only and handled separately.
var nameRe = regexp.MustCompile(`^TS\d+_(N[a-zA-Z0-9]+)_([A-Za-z0-9]+)\.ya?ml$`)

type config struct {
	// root is the consumer repo root. Filesystem reads/writes resolve
	// against it; importPath construction does not (paths-from-root stay
	// the same regardless of CWD).
	root string
	// apiDir and outDir are module-relative (relative to root). Defaults
	// match the 3GPP SBI convention used in this repo.
	apiDir     string
	outDir     string
	modulePath string
	commonYAML string
	commonPkg  string
	verbose    bool
}

func main() {
	var cfg config
	root := &cobra.Command{
		Use:   "sbigen",
		Short: "3GPP SBI OpenAPI -> Go codegen driver",
		Long: `Walks an OpenAPI YAML source directory, invokes oapi-codegen for each
file, and writes the generated Go under an output directory. Cross-file
$refs are resolved through per-file --import-mapping so generated packages
import the right peer packages within the consumer module.

Filesystem resolution: --api and --output are treated as paths from --root.
This separation lets the tool run from any CWD while still constructing
import paths as <module>/<output>/<package>.`,
		RunE: func(_ *cobra.Command, _ []string) error { return run(cfg) },
	}
	root.Flags().StringVarP(&cfg.root, "root", "r", ".", "consumer repo root; --api and --output are resolved relative to this")
	root.Flags().StringVarP(&cfg.apiDir, "api", "a", "api/sbi/REL19", "OpenAPI YAML directory, relative to --root")
	root.Flags().StringVarP(&cfg.outDir, "output", "o", "gen/sbi", "generated Go output directory, relative to --root")
	root.Flags().StringVarP(&cfg.modulePath, "module", "m", "", "consumer's Go module path (required; embedded in cross-package imports of generated code)")
	root.Flags().StringVar(&cfg.commonYAML, "common-yaml", "TS29571_CommonData.yaml", "YAML file containing the schema-only common types")
	root.Flags().StringVar(&cfg.commonPkg, "common-package", "common", "Go package name for the common types")
	root.Flags().BoolVarP(&cfg.verbose, "verbose", "v", false, "verbose output")
	_ = root.MarkFlagRequired("module")

	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}

func run(cfg config) error {
	if _, err := exec.LookPath("oapi-codegen"); err != nil {
		return fmt.Errorf("oapi-codegen not on PATH: install via\n  go install github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@latest")
	}

	absRoot, err := filepath.Abs(cfg.root)
	if err != nil {
		return fmt.Errorf("resolve --root: %w", err)
	}
	// Filesystem locations (absolute, used for I/O).
	apiFS := filepath.Join(absRoot, cfg.apiDir)
	outFS := filepath.Join(absRoot, cfg.outDir)
	// Import-path version of cfg.outDir (forward slashes, module-relative).
	outImportPath := filepath.ToSlash(cfg.outDir)

	commonImport := joinImport(cfg.modulePath, outImportPath, cfg.commonPkg)

	// Pass 1 — common types.
	commonSrc := filepath.Join(apiFS, cfg.commonYAML)
	if _, err := os.Stat(commonSrc); err != nil {
		return fmt.Errorf("common YAML missing: %s", commonSrc)
	}
	commonDst := filepath.Join(outFS, cfg.commonPkg)
	if err := os.MkdirAll(commonDst, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", commonDst, err)
	}
	commonOut := filepath.Join(commonDst, "sbi.gen.go")
	log.Printf("[sbigen] (common) %s -> %s", cfg.commonYAML, commonOut)
	if err := runCodegen([]string{
		// skip-prune keeps schemas that no operation references — required
		// because TS29571 has empty `paths: {}` (it is a schema-only file).
		"-generate", "types,spec,skip-prune",
		"-package", cfg.commonPkg,
		"-o", commonOut,
		commonSrc,
	}, cfg.verbose); err != nil {
		return fmt.Errorf("common codegen: %w", err)
	}

	// Pass 2 — every NF service YAML.
	yamls, err := filepath.Glob(filepath.Join(apiFS, "*.yaml"))
	if err != nil {
		return fmt.Errorf("glob %s: %w", apiFS, err)
	}

	type entry struct{ base, pkg, out, src string }
	var nfs []entry
	pkgByFile := map[string]string{cfg.commonYAML: commonImport}
	for _, y := range yamls {
		base := filepath.Base(y)
		if base == cfg.commonYAML {
			continue
		}
		m := nameRe.FindStringSubmatch(base)
		if m == nil {
			log.Printf("[sbigen] SKIP (unrecognized): %s", base)
			continue
		}
		pkg := strings.ToLower(m[1] + "_" + m[2])
		dst := filepath.Join(outFS, pkg)
		if err := os.MkdirAll(dst, 0o755); err != nil {
			return fmt.Errorf("mkdir %s: %w", dst, err)
		}
		nfs = append(nfs, entry{
			base: base,
			pkg:  pkg,
			src:  y,
			out:  filepath.Join(dst, "sbi.gen.go"),
		})
		pkgByFile[base] = joinImport(cfg.modulePath, outImportPath, pkg)
	}

	// Per-file import-map: ONLY the files this YAML actually $refs (plus
	// common, which is universally useful).
	gen := 0
	for _, e := range nfs {
		body, err := os.ReadFile(e.src)
		if err != nil {
			return fmt.Errorf("read %s: %w", e.src, err)
		}
		seen := map[string]bool{}
		for _, m := range refRe.FindAllStringSubmatch(string(body), -1) {
			ref := m[1]
			if ref == e.base {
				continue // self-ref → don't self-import
			}
			seen[ref] = true
		}
		seen[cfg.commonYAML] = true // always import common

		pieces := make([]string, 0, len(seen))
		for f := range seen {
			imp, ok := pkgByFile[f]
			if !ok {
				return fmt.Errorf("%s: cross-file ref to %s but no generated package known", e.base, f)
			}
			pieces = append(pieces, f+":"+imp)
		}
		sort.Strings(pieces)
		importMap := strings.Join(pieces, ",")

		log.Printf("[sbigen] %s -> %s   (refs: %d)", e.base, e.out, len(seen))
		if err := runCodegen([]string{
			"-generate", "types,client,chi-server,spec",
			"-package", e.pkg,
			"-import-mapping", importMap,
			"-o", e.out,
			e.src,
		}, cfg.verbose); err != nil {
			return fmt.Errorf("oapi-codegen failed for %s: %w", e.base, err)
		}
		gen++
	}
	log.Printf("[sbigen] generated %d NF packages + 1 common package", gen)
	return nil
}

// joinImport assembles a Go import path from module + filesystem-style
// segments. Uses forward slashes regardless of host filepath separator.
func joinImport(parts ...string) string {
	cleaned := make([]string, 0, len(parts))
	for _, p := range parts {
		cleaned = append(cleaned, strings.Trim(filepath.ToSlash(p), "/"))
	}
	return strings.Join(cleaned, "/")
}

func runCodegen(args []string, verbose bool) error {
	cmd := exec.Command("oapi-codegen", args...)
	cmd.Stderr = os.Stderr
	if verbose {
		cmd.Stdout = os.Stdout
	}
	return cmd.Run()
}
