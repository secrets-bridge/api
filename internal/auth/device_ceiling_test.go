package auth_test

import (
	"context"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"

	"github.com/secrets-bridge/api/internal/auth"
	"github.com/secrets-bridge/api/internal/middleware"
	"github.com/secrets-bridge/api/pkg/storage"
)

// fakeSession installs a session of the given kind the way
// middleware.AuthWith does once the cookie resolves, so the ceiling can
// read the kind off the request context.
func fakeSession(id uuid.UUID, kind storage.SessionKind) fiber.Handler {
	return func(c fiber.Ctx) error {
		c.SetContext(context.WithValue(c.Context(), middleware.CtxKeySession,
			&storage.Session{ID: id, Kind: kind}))
		return c.Next()
	}
}

// capturingAuditor records what the ceiling audits.
type capturingAuditor struct {
	mu     sync.Mutex
	events []storage.AuditEvent
	err    error
}

func (a *capturingAuditor) Append(_ context.Context, e *storage.AuditEvent) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, *e)
	return a.err
}

func (a *capturingAuditor) all() []storage.AuditEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]storage.AuditEvent(nil), a.events...)
}

// withAuditor installs a capturing auditor for one test and restores
// the previous value. The auditor is package-level (set once at boot in
// cmd/api), so these tests must not run in parallel with each other.
func withAuditor(t *testing.T) *capturingAuditor {
	t.Helper()
	a := &capturingAuditor{}
	auth.SetDeviceCeilingAuditor(a)
	t.Cleanup(func() { auth.SetDeviceCeilingAuditor(nil) })
	return a
}

// ceilingApp builds a one-route app behind an identity, a session of
// the given kind, and the ceiling-wrapped resolver, which is how
// cmd/api wires it.
func ceilingApp(userID string, kind storage.SessionKind, sessionID uuid.UUID, inner auth.Resolver, guard func(auth.Resolver) fiber.Handler) *fiber.App {
	app := fiber.New()
	app.Use(fakeAuth(userID))
	app.Use(fakeSession(sessionID, kind))
	app.Post("/x", guard(auth.NewCeilingResolver(inner)), okHandler)
	return app
}

func post(t *testing.T, app *fiber.App) int {
	t.Helper()
	resp, err := app.Test(httptest.NewRequest("POST", "/x", nil))
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode
}

// --- the boundary itself ---------------------------------------------

// A developer who is also an approver must not approve through an
// assistant. This is acceptance criterion 1 of api#375, checked at the
// guard rather than through an MCP tool.
func TestCeiling_ApproverCannotApproveThroughADeviceSession(t *testing.T) {
	held := &stubResolver{byUser: map[string][]auth.Grant{
		"alice": {{Permission: string(auth.PermSecretApprove)}},
	}}

	device := ceilingApp("alice", storage.SessionKindDevice, uuid.New(), held,
		func(r auth.Resolver) fiber.Handler { return auth.Require(auth.PermSecretApprove, r) })
	if got := post(t, device); got != 403 {
		t.Errorf("device session holding secret.approve: want 403, got %d", got)
	}

	// Control: the same user, the same grant, a browser session. If this
	// fails the ceiling is refusing everyone, not just device sessions.
	browser := ceilingApp("alice", storage.SessionKindBrowser, uuid.New(), held,
		func(r auth.Resolver) fiber.Handler { return auth.Require(auth.PermSecretApprove, r) })
	if got := post(t, browser); got != 204 {
		t.Errorf("browser session holding secret.approve: want 204, got %d", got)
	}
}

// The ceiling is an intersection, not a substitution: being on the
// allowlist does not grant a permission the user never had. Acceptance
// criterion 2.
func TestCeiling_UserLackingAPermittedPermissionIsStillRefused(t *testing.T) {
	// secret.list IS on the ceiling, but this user does not hold it.
	noGrants := &stubResolver{byUser: map[string][]auth.Grant{
		"bob": {{Permission: string(auth.PermSecretRequest)}},
	}}
	app := ceilingApp("bob", storage.SessionKindDevice, uuid.New(), noGrants,
		func(r auth.Resolver) fiber.Handler { return auth.Require(auth.PermSecretList, r) })
	if got := post(t, app); got != 403 {
		t.Errorf("device session without secret.list: want 403, got %d", got)
	}
}

func TestCeiling_PermittedPermissionTheUserHoldsPasses(t *testing.T) {
	held := &stubResolver{byUser: map[string][]auth.Grant{
		"carol": {{Permission: string(auth.PermSecretList)}},
	}}
	app := ceilingApp("carol", storage.SessionKindDevice, uuid.New(), held,
		func(r auth.Resolver) fiber.Handler { return auth.Require(auth.PermSecretList, r) })
	if got := post(t, app); got != 204 {
		t.Errorf("device session holding secret.list: want 204, got %d", got)
	}
}

// Every guard that refuses must consult the ceiling ITSELF, not just
// inherit the filtered grant list. The audit row is what distinguishes
// the two: the CeilingResolver produces a 403 silently, so a guard
// missing its own check still refuses but never records WHAT was tried.
// Asserting the row per guard is therefore the only way this test fails
// when a guard drops the check.
func TestCeiling_EveryRefusingGuardChecksTheCeilingItself(t *testing.T) {
	held := &stubResolver{byUser: map[string][]auth.Grant{
		"dave": {{Permission: string(auth.PermRoleEdit)}},
	}}
	scopeFn := func(fiber.Ctx) (map[string]string, error) { return map[string]string{}, nil }

	guards := map[string]func(auth.Resolver) fiber.Handler{
		"Require":            func(r auth.Resolver) fiber.Handler { return auth.Require(auth.PermRoleEdit, r) },
		"RequireAny":         func(r auth.Resolver) fiber.Handler { return auth.RequireAny(auth.PermRoleEdit, r) },
		"RequireAnyOf":       func(r auth.Resolver) fiber.Handler { return auth.RequireAnyOf(r, auth.PermRoleEdit) },
		"RequireAnyOfGlobal": func(r auth.Resolver) fiber.Handler { return auth.RequireAnyOfGlobal(r, auth.PermRoleEdit) },
		"RequireScoped":      func(r auth.Resolver) fiber.Handler { return auth.RequireScoped(auth.PermRoleEdit, scopeFn, r) },
	}
	for name, guard := range guards {
		t.Run(name, func(t *testing.T) {
			auditor := withAuditor(t)
			sessionID := uuid.New()

			if got := post(t, ceilingApp("dave", storage.SessionKindDevice, sessionID, held, guard)); got != 403 {
				t.Errorf("%s let a device session through on role.edit: want 403, got %d", name, got)
			}
			// The guard-level check is what writes this. No row means the
			// guard is relying on the resolver filter alone, so a refusal
			// through it would be invisible in the audit trail.
			events := auditor.all()
			if len(events) != 1 {
				t.Fatalf("%s: want 1 ceiling audit row (the guard must check the ceiling itself), got %d", name, len(events))
			}
			if events[0].CorrelationID != sessionID {
				t.Errorf("%s: audit row correlates to %s, want the session %s", name, events[0].CorrelationID, sessionID)
			}
			if events[0].Metadata["actor_permission_attempted"] != string(auth.PermRoleEdit) {
				t.Errorf("%s: audit row does not name role.edit as attempted", name)
			}

			// A browser session holding the same grant is untouched, and
			// writes no ceiling row.
			if got := post(t, ceilingApp("dave", storage.SessionKindBrowser, uuid.New(), held, guard)); got != 204 {
				t.Errorf("%s refused a browser session holding role.edit: want 204, got %d", name, got)
			}
			if n := len(auditor.all()); n != 1 {
				t.Errorf("%s: a browser session added a ceiling row (now %d)", name, n)
			}
		})
	}
}

// A guard that accepts several permissions stays reachable through one
// the ceiling permits; it is only refused when none of them is.
func TestCeiling_MultiPermissionGuardStaysReachableViaAPermittedPermission(t *testing.T) {
	held := &stubResolver{byUser: map[string][]auth.Grant{
		"erin": {{Permission: string(auth.PermSecretList)}},
	}}
	app := ceilingApp("erin", storage.SessionKindDevice, uuid.New(), held,
		func(r auth.Resolver) fiber.Handler {
			// secret.approve is off the ceiling, secret.list is on it.
			return auth.RequireAnyOf(r, auth.PermSecretApprove, auth.PermSecretList)
		})
	if got := post(t, app); got != 204 {
		t.Errorf("want 204 via the permitted permission, got %d", got)
	}
}

// Taking a role away takes effect on a session that already exists, so
// an assistant cannot keep using a permission the person revoked.
// Acceptance criterion 5.
func TestCeiling_RevokingAGrantTakesEffectWithoutReissue(t *testing.T) {
	res := &stubResolver{byUser: map[string][]auth.Grant{
		"frank": {{Permission: string(auth.PermSecretList)}},
	}}
	sessionID := uuid.New()
	build := func() *fiber.App {
		return ceilingApp("frank", storage.SessionKindDevice, sessionID, res,
			func(r auth.Resolver) fiber.Handler { return auth.Require(auth.PermSecretList, r) })
	}
	if got := post(t, build()); got != 204 {
		t.Fatalf("before revocation: want 204, got %d", got)
	}
	res.byUser["frank"] = nil // the grant is revoked; the session is not reissued
	if got := post(t, build()); got != 403 {
		t.Errorf("after revocation, same session: want 403, got %d", got)
	}
}

// --- the audit trail --------------------------------------------------

// Acceptance criterion 4: the refusal names the permission that was
// attempted, so probing the boundary is visible.
func TestCeiling_RefusalIsAuditedWithTheAttemptedPermission(t *testing.T) {
	auditor := withAuditor(t)
	held := &stubResolver{byUser: map[string][]auth.Grant{
		"grace": {{Permission: string(auth.PermSecretApprove)}},
	}}
	sessionID := uuid.New()
	app := ceilingApp("grace", storage.SessionKindDevice, sessionID, held,
		func(r auth.Resolver) fiber.Handler { return auth.Require(auth.PermSecretApprove, r) })
	if got := post(t, app); got != 403 {
		t.Fatalf("want 403, got %d", got)
	}

	events := auditor.all()
	if len(events) != 1 {
		t.Fatalf("want exactly 1 audit event, got %d", len(events))
	}
	e := events[0]
	if e.Action != "auth.device.ceiling.refused" {
		t.Errorf("action = %q", e.Action)
	}
	if e.Status != storage.AuditStatusDenied {
		t.Errorf("status = %q, want denied", e.Status)
	}
	if e.Actor != "user:grace" {
		t.Errorf("actor = %q, want user:grace", e.Actor)
	}
	if e.CorrelationID != sessionID {
		t.Errorf("correlation_id = %s, want the session id %s", e.CorrelationID, sessionID)
	}
	if got := e.Metadata["actor_permission_attempted"]; got != string(auth.PermSecretApprove) {
		t.Errorf("actor_permission_attempted = %v, want %q", got, auth.PermSecretApprove)
	}
	if got := e.Metadata["kind"]; got != string(storage.SessionKindDevice) {
		t.Errorf("kind = %v, want device", got)
	}
	if got := e.Metadata["refusal_reason"]; got != "beyond_device_ceiling" {
		t.Errorf("refusal_reason = %v", got)
	}
	if !strings.Contains(e.Resource, sessionID.String()) {
		t.Errorf("resource %q does not name the session", e.Resource)
	}
}

// A browser session refused for lacking a permission is the ordinary
// RBAC path and must not produce a ceiling row.
func TestCeiling_BrowserRefusalIsNotAuditedAsACeilingRefusal(t *testing.T) {
	auditor := withAuditor(t)
	app := ceilingApp("heidi", storage.SessionKindBrowser, uuid.New(),
		&stubResolver{byUser: map[string][]auth.Grant{"heidi": nil}},
		func(r auth.Resolver) fiber.Handler { return auth.Require(auth.PermSecretApprove, r) })
	if got := post(t, app); got != 403 {
		t.Fatalf("want 403, got %d", got)
	}
	if n := len(auditor.all()); n != 0 {
		t.Errorf("want no ceiling audit rows for a browser session, got %d", n)
	}
}

// Losing the audit row must not turn a correct 403 into a 500.
func TestCeiling_RefusalStandsWhenAuditingFails(t *testing.T) {
	auditor := withAuditor(t)
	auditor.err = context.DeadlineExceeded
	app := ceilingApp("ivan", storage.SessionKindDevice, uuid.New(),
		&stubResolver{byUser: map[string][]auth.Grant{
			"ivan": {{Permission: string(auth.PermRoleEdit)}},
		}},
		func(r auth.Resolver) fiber.Handler { return auth.Require(auth.PermRoleEdit, r) })
	if got := post(t, app); got != 403 {
		t.Errorf("want 403 even when the audit append fails, got %d", got)
	}
}

// --- the resolver filter ----------------------------------------------

func TestCeilingResolver_FiltersDeviceSessionsOnly(t *testing.T) {
	inner := &stubResolver{byUser: map[string][]auth.Grant{
		"judy": {
			{Permission: string(auth.PermSecretList)},
			{Permission: string(auth.PermSecretApprove)},
			{Permission: string(auth.PermRoleEdit)},
		},
	}}
	r := auth.NewCeilingResolver(inner)

	browserCtx := context.WithValue(context.Background(), middleware.CtxKeySession,
		&storage.Session{ID: uuid.New(), Kind: storage.SessionKindBrowser})
	got, err := r.Resolve(browserCtx, "judy")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Errorf("browser session: want all 3 grants, got %d", len(got))
	}

	deviceCtx := context.WithValue(context.Background(), middleware.CtxKeySession,
		&storage.Session{ID: uuid.New(), Kind: storage.SessionKindDevice})
	got, err = r.Resolve(deviceCtx, "judy")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Permission != string(auth.PermSecretList) {
		t.Errorf("device session: want only secret.list, got %v", got)
	}

	// No session at all (agent auth, background work) is untouched.
	got, err = r.Resolve(context.Background(), "judy")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Errorf("no session: want all 3 grants, got %d", len(got))
	}
}

// The inner resolver may hand back a shared backing array; filtering in
// place would corrupt what the next caller sees.
func TestCeilingResolver_DoesNotMutateTheInnerResult(t *testing.T) {
	shared := []auth.Grant{
		{Permission: string(auth.PermSecretApprove)},
		{Permission: string(auth.PermSecretList)},
	}
	inner := &stubResolver{byUser: map[string][]auth.Grant{"ken": shared}}
	deviceCtx := context.WithValue(context.Background(), middleware.CtxKeySession,
		&storage.Session{ID: uuid.New(), Kind: storage.SessionKindDevice})

	if _, err := auth.NewCeilingResolver(inner).Resolve(deviceCtx, "ken"); err != nil {
		t.Fatal(err)
	}
	if shared[0].Permission != string(auth.PermSecretApprove) || len(shared) != 2 {
		t.Errorf("the inner slice was mutated: %v", shared)
	}
}

// --- the allowlist shape ----------------------------------------------

// Fail-closed: a permission added to the catalog later is refused until
// someone deliberately puts it on the allowlist. This test is what
// turns "we forgot" into a visible decision.
func TestCeiling_EveryCatalogPermissionOutsideTheAllowlistIsRefused(t *testing.T) {
	allowed := make(map[auth.Permission]struct{}, len(auth.DeviceCeiling()))
	for _, p := range auth.DeviceCeiling() {
		allowed[p] = struct{}{}
	}
	for _, d := range auth.Catalog {
		_, onAllowlist := allowed[d.Key]
		if auth.PermittedForDeviceSession(d.Key) != onAllowlist {
			t.Errorf("%s: PermittedForDeviceSession disagrees with the allowlist", d.Key)
		}
		if !onAllowlist && auth.PermittedForDeviceSession(d.Key) {
			t.Errorf("%s is not on the allowlist but is permitted", d.Key)
		}
	}
}

func TestCeiling_EveryDeniedPermissionIsRefused(t *testing.T) {
	if len(auth.DeviceCeilingDenied) == 0 {
		t.Fatal("the denied list is empty; this test would pass vacuously")
	}
	for p, reason := range auth.DeviceCeilingDenied {
		if auth.PermittedForDeviceSession(p) {
			t.Errorf("%s is permitted on a device session but is denied: %s", p, reason)
		}
		if reason == "" {
			t.Errorf("%s has no stated reason", p)
		}
	}
}

// Every allowlist entry must be a real catalog permission, or the
// ceiling would be permitting a string no guard ever checks.
func TestCeiling_AllowlistEntriesAreAllInTheCatalog(t *testing.T) {
	for _, p := range auth.DeviceCeiling() {
		if !auth.IsKnown(string(p)) {
			t.Errorf("%s is on the device ceiling but not in the catalog", p)
		}
	}
}

func TestIntersectWithDeviceCeiling(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{"absent scope means the whole ceiling", nil, nil},
		{"empty scope means the whole ceiling", []string{}, nil},
		{
			"an over-ask is clamped",
			[]string{"secret.list", "secret.approve", "role.edit"},
			[]string{"secret.list"},
		},
		{
			"asking for less than the ceiling is honoured in order",
			[]string{"audit.read", "secret.list"},
			[]string{"audit.read", "secret.list"},
		},
		{"duplicates collapse", []string{"secret.list", "secret.list"}, []string{"secret.list"}},
		{"unknown strings are dropped", []string{"not.a.permission"}, nil},
		{"an all-denied ask collapses to the ceiling", []string{"secret.approve", "agent.mint"}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := auth.IntersectWithDeviceCeiling(tc.in)
			if len(got) != len(tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("got %v, want %v", got, tc.want)
				}
			}
		})
	}
}
