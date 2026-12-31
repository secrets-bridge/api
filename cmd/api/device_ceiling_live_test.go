package main

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/secrets-bridge/api/internal/middleware"
	"github.com/secrets-bridge/api/internal/services"
	"github.com/secrets-bridge/api/pkg/storage"
)

// api#375: the device-session permission ceiling, driven through the
// REAL router from newApp so the guards, their order and the wiring in
// main.go are all under test. Acceptance criterion 1 asks for a direct
// API call rather than an MCP tool; this is it.

// deviceSessionFor seeds a user and issues a DEVICE session for them,
// returning the cookie. The browser counterpart is sessionFor.
func (l *liveApp) deviceSessionFor(t *testing.T, userID uuid.UUID, email string) string {
	t.Helper()
	ctx := t.Context()
	if _, err := l.pool.Exec(ctx,
		`INSERT INTO local_users (id, email, password_hash, display_name) VALUES ($1, $2, '\x00', $2)`,
		userID, email); err != nil {
		t.Fatalf("seed user %s: %v", email, err)
	}
	sessions := services.NewSessionService(storage.NewSessions(l.pool), storage.NewAuditEvents(l.pool))
	issued, err := sessions.IssueDevice(ctx, userID, "198.51.100.7", "mcp-server/test")
	if err != nil {
		t.Fatalf("issue device session: %v", err)
	}
	// Fresh MFA, so a refusal can only be the ceiling and never the
	// step-up gate that sits behind it on the approve route.
	if err := sessions.MarkMFA(ctx, issued.Session.ID, time.Now().UTC()); err != nil {
		t.Fatalf("mark mfa: %v", err)
	}
	if issued.Session.Kind != storage.SessionKindDevice {
		t.Fatalf("issued session kind = %q, want device", issued.Session.Kind)
	}
	return middleware.SessionCookieName + "=" + issued.CookieValue
}

func TestLive_DeviceCeiling_ApproverCannotApproveThroughADeviceSession(t *testing.T) {
	l := newLiveApp(t)

	// One user who genuinely holds secret.approve, at global scope.
	uid := uuid.New()
	l.addGrant(t, uid.String(), []string{"secret.approve"}, "{}")
	deviceCookie := l.deviceSessionFor(t, uid, "approver-device@example.com")

	// The request id does not need to exist: the guard runs before the
	// handler, so a ceiling refusal is a 403 and a pass-through is
	// anything else (a 404 from the handler, say).
	reqID := uuid.New().String()
	status, body := l.callAs(t, "POST", "/api/v1/requests/"+reqID+"/approve",
		map[string]string{"Cookie": deviceCookie}, map[string]any{})
	if status != 403 {
		t.Fatalf("device session holding secret.approve: want 403, got %d (%s)", status, body)
	}

	// The same user and grant on a BROWSER session must get past the
	// guard. Without this, a ceiling that refuses everyone would pass
	// the test above.
	browserUID := uuid.New()
	l.addGrant(t, browserUID.String(), []string{"secret.approve"}, "{}")
	browserCookie := l.sessionFor(t, browserUID, "approver-browser@example.com")
	status, body = l.callAs(t, "POST", "/api/v1/requests/"+reqID+"/approve",
		map[string]string{"Cookie": browserCookie}, map[string]any{})
	if status == 403 {
		t.Fatalf("browser session holding secret.approve was refused by the guard: %d (%s)", status, body)
	}

	// Acceptance criterion 4: the refusal names what was attempted.
	row := l.requireOneAudit(t, "auth.device.ceiling.refused", uid.String())
	if got := row.Metadata["actor_permission_attempted"]; got != "secret.approve" {
		t.Errorf("audit actor_permission_attempted = %v, want secret.approve", got)
	}
	if got := row.Metadata["kind"]; got != "device" {
		t.Errorf("audit kind = %v, want device", got)
	}
	if got := row.Metadata["refusal_reason"]; got != "beyond_device_ceiling" {
		t.Errorf("audit refusal_reason = %v, want beyond_device_ceiling", got)
	}
}

// A permission ON the ceiling still works from a device session, so the
// ceiling narrows rather than disabling the session outright.
func TestLive_DeviceCeiling_PermittedPermissionStillWorks(t *testing.T) {
	l := newLiveApp(t)

	uid := uuid.New()
	l.addGrant(t, uid.String(), []string{"agent.list"}, "{}")
	cookie := l.deviceSessionFor(t, uid, "lister-device@example.com")

	status, body := l.callAs(t, "GET", "/api/v1/agents", map[string]string{"Cookie": cookie}, nil)
	if status != 200 {
		t.Fatalf("device session holding agent.list on GET /agents: want 200, got %d (%s)", status, body)
	}
}

// The ceiling is an intersection: being on the allowlist does not grant
// a permission the user never had. Acceptance criterion 2.
func TestLive_DeviceCeiling_UserWithoutThePermissionIsStillRefused(t *testing.T) {
	l := newLiveApp(t)

	// agent.list IS on the ceiling; this user holds something else.
	uid := uuid.New()
	l.addGrant(t, uid.String(), []string{"secret.request"}, "{}")
	cookie := l.deviceSessionFor(t, uid, "ungranted-device@example.com")

	status, body := l.callAs(t, "GET", "/api/v1/agents", map[string]string{"Cookie": cookie}, nil)
	if status != 403 {
		t.Fatalf("device session without agent.list: want 403, got %d (%s)", status, body)
	}
}

// Removing a permission from a user takes effect on the device sessions
// they already hold, with no reissue. Acceptance criterion 5.
func TestLive_DeviceCeiling_RevokingAGrantAffectsAnExistingDeviceSession(t *testing.T) {
	l := newLiveApp(t)

	uid := uuid.New()
	roleID := l.addGrant(t, uid.String(), []string{"agent.list"}, "{}")
	cookie := l.deviceSessionFor(t, uid, "revoked-device@example.com")

	if status, body := l.callAs(t, "GET", "/api/v1/agents",
		map[string]string{"Cookie": cookie}, nil); status != 200 {
		t.Fatalf("before revocation: want 200, got %d (%s)", status, body)
	}

	if _, err := l.pool.Exec(t.Context(),
		`DELETE FROM user_roles WHERE user_id = $1 AND role_id = $2`, uid.String(), roleID); err != nil {
		t.Fatalf("revoke grant: %v", err)
	}

	// Same cookie, same session row, no reissue.
	if status, body := l.callAs(t, "GET", "/api/v1/agents",
		map[string]string{"Cookie": cookie}, nil); status != 403 {
		t.Fatalf("after revocation on the same session: want 403, got %d (%s)", status, body)
	}
}

// Every admin surface the issue names must be refused from a device
// session even when the user holds it. Table-driven over the routes
// rather than the permissions, so a route that forgets its guard shows
// up here.
func TestLive_DeviceCeiling_AdminSurfacesAreRefused(t *testing.T) {
	cases := []struct {
		perm   string
		method string
		path   string
	}{
		{"role.edit", "POST", "/api/v1/roles"},
		{"workflow.edit", "POST", "/api/v1/workflows"},
		{"policy.edit", "POST", "/api/v1/policies"},
		{"agent.mint", "POST", "/api/v1/agents"},
		{"auth.sso.edit", "POST", "/api/v1/sso/providers"},
	}
	for _, tc := range cases {
		t.Run(tc.perm, func(t *testing.T) {
			l := newLiveApp(t)
			uid := uuid.New()
			l.addGrant(t, uid.String(), []string{tc.perm}, "{}")
			cookie := l.deviceSessionFor(t, uid, tc.perm+"-device@example.com")

			status, body := l.callAs(t, tc.method, tc.path,
				map[string]string{"Cookie": cookie}, map[string]any{})
			if status != 403 {
				t.Errorf("%s %s with %s on a device session: want 403, got %d (%s)",
					tc.method, tc.path, tc.perm, status, body)
			}
		})
	}
}
