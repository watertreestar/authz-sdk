package authz

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// Architectural regression guard: canonical models must not quietly regain
// aliases, legacy entry points or principal/result evidence duplicates.
func TestCanonicalAPIHasNoCompatibilityLayer(t *testing.T) {
	forbidden := map[string]bool{"SubjectToPrincipal": true, "PrincipalToSubject": true, "FromApplicationDelegation": true, "ToUnifiedSelector": true, "WithPrincipal": true, "PrincipalFromContext": true, "Authenticated": true, "ValidateDelegationAccess": true}
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == ".idea" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.FuncDecl:
				if forbidden[n.Name.Name] {
					t.Errorf("obsolete entry point %s in %s", n.Name.Name, path)
				}
				if n.Recv != nil && (strings.HasPrefix(filepath.ToSlash(path), "mfa/") && n.Name.Name == "Activate" || strings.HasPrefix(filepath.ToSlash(path), "recovery/") && n.Name.Name == "Complete") {
					t.Errorf("proof-free stub in %s", path)
				}
			case *ast.TypeSpec:
				if n.Assign.IsValid() {
					t.Errorf("model alias %s in %s", n.Name.Name, path)
				}
				if filepath.Dir(path) == "." && (n.Name.Name == "Subject" || n.Name.Name == "Resource" || n.Name.Name == "Decision" || n.Name.Name == "Effect" || n.Name.Name == "Constraint") {
					t.Errorf("duplicate root model %s", n.Name.Name)
				}
				if n.Name.Name == "LegacyAdapter" || n.Name.Name == "SessionToucher" || n.Name.Name == "SessionLimiter" {
					t.Errorf("compatibility type %s", n.Name.Name)
				}
				if s, ok := n.Type.(*ast.StructType); ok && filepath.ToSlash(path) == "authn/result.go" && n.Name.Name == "AuthResult" {
					for _, field := range s.Fields.List {
						for _, name := range field.Names {
							if name.Name == "Principal" || name.Name == "Method" || name.Name == "Assurance" {
								t.Errorf("duplicate AuthResult field %s", name.Name)
							}
						}
					}
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
