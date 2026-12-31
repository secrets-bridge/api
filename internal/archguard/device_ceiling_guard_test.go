package archguard

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"testing"
)

// A device session is driven by an AI assistant, so it must be able to
// do strictly less than the person who authorized it (api#375). The
// ceiling is an allowlist in internal/auth/device_ceiling.go; this
// guard fails the build if a permission the issue names as denied ever
// reaches that allowlist, which is how a route guarded by a denied
// permission would become reachable from a device session.
//
// Same posture as the Argo CD guard in this package: parse the source
// rather than import it, so the rule reads the code a reviewer sees and
// cannot be satisfied by a test-only override.

const (
	ceilingFile = "../auth/device_ceiling.go"
	// allowlistVar is the map whose keys are the permitted permissions.
	allowlistVar = "deviceCeiling"
	// deniedVar maps each permission that must never be permitted to
	// the reason it is excluded.
	deniedVar = "DeviceCeilingDenied"
)

// mapKeys returns the identifier names used as keys in the composite
// literal assigned to the package-level var called name. Keys are
// permission constants (`PermSecretApprove`), so the identifier is what
// we compare; this deliberately does not resolve them to their string
// values, because renaming a constant should not slip past the guard.
func mapKeys(t *testing.T, src []byte, filename, name string) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), filename, src, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", filename, err)
	}
	var out []string
	found := false
	ast.Inspect(f, func(n ast.Node) bool {
		vs, ok := n.(*ast.ValueSpec)
		if !ok {
			return true
		}
		for i, ident := range vs.Names {
			if ident.Name != name || i >= len(vs.Values) {
				continue
			}
			lit, ok := vs.Values[i].(*ast.CompositeLit)
			if !ok {
				t.Fatalf("%s: var %s is not a composite literal", filename, name)
			}
			found = true
			for _, el := range lit.Elts {
				kv, ok := el.(*ast.KeyValueExpr)
				if !ok {
					t.Fatalf("%s: var %s has a non key/value element", filename, name)
				}
				key, ok := kv.Key.(*ast.Ident)
				if !ok {
					t.Fatalf("%s: var %s has a non-identifier key", filename, name)
				}
				out = append(out, key.Name)
			}
		}
		return true
	})
	if !found {
		t.Fatalf("%s: var %s not found", filename, name)
	}
	return out
}

// overlap returns the allowlist entries that also appear on the denied
// list. Empty means the two are disjoint, which is the rule.
func overlap(allowed, denied []string) []string {
	deniedSet := make(map[string]struct{}, len(denied))
	for _, d := range denied {
		deniedSet[d] = struct{}{}
	}
	var bad []string
	for _, a := range allowed {
		if _, isDenied := deniedSet[a]; isDenied {
			bad = append(bad, a)
		}
	}
	return bad
}

func TestDeviceCeiling_AllowlistExcludesEveryDeniedPermission(t *testing.T) {
	path := filepath.Clean(ceilingFile)
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	allowed := mapKeys(t, src, path, allowlistVar)
	denied := mapKeys(t, src, path, deniedVar)

	if len(allowed) == 0 {
		t.Fatalf("%s: %s is empty; a device session could do nothing at all", path, allowlistVar)
	}
	if len(denied) == 0 {
		t.Fatalf("%s: %s is empty; the guard would pass vacuously", path, deniedVar)
	}
	if bad := overlap(allowed, denied); len(bad) > 0 {
		t.Errorf("%s: these permissions are on BOTH the device-session allowlist and the denied list: %v\n"+
			"A device session is driven by an assistant, not read by the person who authorized it. "+
			"Remove them from %s, or change the issue (api#375) first and get maintainer agreement.",
			path, bad, allowlistVar)
	}
}

// TestDeviceCeiling_GuardCatchesADeniedPermission is the guard's own
// test: it runs the same check over a fixture whose allowlist has been
// widened to include an approval permission, and fails if that is NOT
// reported. Without this, a broken matcher would let the check above
// pass silently forever.
func TestDeviceCeiling_GuardCatchesADeniedPermission(t *testing.T) {
	const fixture = `package auth

var deviceCeiling = map[Permission]struct{}{
	PermSecretList:    {},
	PermSecretRequest: {},
	PermSecretApprove: {},
}

var DeviceCeilingDenied = map[Permission]string{
	PermSecretApprove: "approval is the human control point",
	PermAgentMint:     "mints a credential",
}
`
	allowed := mapKeys(t, []byte(fixture), "fixture.go", allowlistVar)
	denied := mapKeys(t, []byte(fixture), "fixture.go", deniedVar)

	bad := overlap(allowed, denied)
	if len(bad) != 1 || bad[0] != "PermSecretApprove" {
		t.Fatalf("guard did not catch a denied permission added to the allowlist: got %v, want [PermSecretApprove]", bad)
	}
}
