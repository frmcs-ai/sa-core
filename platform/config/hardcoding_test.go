// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package config

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestCoreConfigCallsDoNotEmbedOperationalDefaults is the release guard for
// NF/platform startup configuration. Protocol constants remain in their
// clause-cited packages; deployment choices belong in operator_defaults.json.
func TestCoreConfigCallsDoNotEmbedOperationalDefaults(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	areas := []string{"nf", "platform", "infra", "cmd"}
	fset := token.NewFileSet()
	for _, area := range areas {
		err := filepath.WalkDir(filepath.Join(root, area), func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() {
				if entry.Name() == "vendor" || entry.Name() == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			aliases := map[string]bool{}
			for _, imported := range file.Imports {
				value, err := strconv.Unquote(imported.Path.Value)
				if err != nil || value != "github.com/makemytechnology/mmt-studio-core/platform/config" {
					continue
				}
				name := "config"
				if imported.Name != nil {
					name = imported.Name.Name
				}
				aliases[name] = true
			}
			ast.Inspect(file, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok || len(call.Args) < 2 {
					return true
				}
				selector, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				owner, ok := selector.X.(*ast.Ident)
				if !ok || !aliases[owner.Name] || !isDefaultedConfigFunction(selector.Sel.Name) {
					return true
				}
				if isEmbeddedOperationalDefault(call.Args[1]) {
					t.Errorf("%s: %s embeds an operational default; use operator_defaults.json", fset.Position(call.Pos()), selector.Sel.Name)
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatalf("scan %s: %v", area, err)
		}
	}
}

// TestCoreDurationLiteralsAreCitedSpecConstants prevents an operational
// timeout from being reintroduced anywhere in the shipped core. A literal
// duration is permitted only in a const declaration whose own comment names a
// local TS/RFC clause; deployment durations belong in operator_defaults.json.
func TestCoreDurationLiteralsAreCitedSpecConstants(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	areas := []string{"nf", "platform", "infra", "cmd"}
	fset := token.NewFileSet()
	for _, area := range areas {
		err := filepath.WalkDir(filepath.Join(root, filepath.FromSlash(area)), func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() {
				if entry.Name() == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			file, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
			if err != nil {
				return err
			}
			type span struct{ start, end token.Pos }
			var citedConstants []span
			for _, declaration := range file.Decls {
				group, ok := declaration.(*ast.GenDecl)
				if !ok || group.Tok != token.CONST {
					continue
				}
				groupText := commentGroupText(group.Doc)
				for _, rawSpec := range group.Specs {
					valueSpec, ok := rawSpec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					comment := groupText + commentGroupText(valueSpec.Doc) + commentGroupText(valueSpec.Comment)
					if strings.Contains(comment, "§") &&
						(strings.Contains(comment, "TS ") || strings.Contains(comment, "RFC ")) {
						citedConstants = append(citedConstants, span{valueSpec.Pos(), valueSpec.End()})
					}
				}
			}
			reported := map[int]bool{}
			ast.Inspect(file, func(node ast.Node) bool {
				expression, ok := node.(ast.Expr)
				if !ok || !staticDurationLiteral(expression) {
					return true
				}
				for _, allowed := range citedConstants {
					if expression.Pos() >= allowed.start && expression.End() <= allowed.end {
						return false
					}
				}
				if hasAdjacentSpecCitation(file, fset, expression.Pos()) {
					return false
				}
				line := fset.Position(expression.Pos()).Line
				if !reported[line] {
					reported[line] = true
					t.Errorf("%s: literal duration is not a clause-cited protocol constant; use operator_defaults.json", fset.Position(expression.Pos()))
				}
				return false
			})
			return nil
		})
		if err != nil {
			t.Fatalf("scan %s durations: %v", area, err)
		}
	}
}

func hasAdjacentSpecCitation(file *ast.File, fset *token.FileSet, position token.Pos) bool {
	line := fset.Position(position).Line
	for _, group := range file.Comments {
		endLine := fset.Position(group.End()).Line
		if endLine < line-1 || endLine > line {
			continue
		}
		comment := group.Text()
		if strings.Contains(comment, "§") &&
			(strings.Contains(comment, "TS ") || strings.Contains(comment, "RFC ")) {
			return true
		}
	}
	return false
}

func commentGroupText(group *ast.CommentGroup) string {
	if group == nil {
		return ""
	}
	return group.Text()
}

func staticDurationLiteral(expression ast.Expr) bool {
	switch expression.(type) {
	case *ast.BinaryExpr, *ast.UnaryExpr:
	default:
		return false
	}
	hasUnit := false
	valid := true
	ast.Inspect(expression, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.BasicLit:
			if value.Kind != token.INT && value.Kind != token.FLOAT {
				valid = false
			}
		case *ast.SelectorExpr:
			owner, ok := value.X.(*ast.Ident)
			if !ok || owner.Name != "time" || !isDurationUnit(value.Sel.Name) {
				valid = false
				return false
			}
			hasUnit = true
			return false
		case *ast.BinaryExpr, *ast.UnaryExpr, *ast.ParenExpr:
			return true
		case *ast.Ident:
			// Identifiers other than the `time` selector owner make the
			// expression dynamic or named, not an embedded literal.
			valid = false
		case nil:
		default:
			valid = false
		}
		return valid
	})
	return valid && hasUnit
}

func isDurationUnit(name string) bool {
	switch name {
	case "Nanosecond", "Microsecond", "Millisecond", "Second", "Minute", "Hour":
		return true
	default:
		return false
	}
}

func isDefaultedConfigFunction(name string) bool {
	switch name {
	case "String", "Int", "Int32", "Int64", "Duration", "Float64", "Bool":
		return true
	default:
		return false
	}
}

func isEmbeddedOperationalDefault(expression ast.Expr) bool {
	switch value := expression.(type) {
	case *ast.BasicLit:
		switch value.Kind {
		case token.STRING:
			decoded, err := strconv.Unquote(value.Value)
			return err != nil || decoded != ""
		case token.INT, token.FLOAT:
			return strings.Trim(value.Value, "0.") != ""
		}
	case *ast.Ident:
		return false
	}
	// Named expressions are permitted only because they are reviewable protocol
	// constants (for example timers.NFHeartbeatDefault), or values already
	// obtained from the manifest/profile at a higher layer.
	return false
}
