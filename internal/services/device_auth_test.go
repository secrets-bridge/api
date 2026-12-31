package services_test

// Integration tests for the device authorization grant (api#374).
//
// Postgres-backed; TEST_DATABASE_URL gates the suite. The rate-limit
// test additionally needs TEST_REDIS_URL and skips without it.

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"github.com/secrets-bridge/api/internal/auth"
	"github.com/secrets-bridge/api/internal/services"
	"github.com/secrets-bridge/api/pkg/runtime"
	"github.com/secrets-bridge/api/pkg/storage"
)

// fastPoll removes the RFC 8628 interval so a test can poll twice in a
// row without earning slow_down. Tests that exercise slow_down set
// their own interval instead.
func fastPoll() services.DeviceAuthPolicy {
	return services.DeviceAuthPolicy{
		CodeTTL:      10 * time.Minute,
		PollInterval: time.Nanosecond,
	}
}

func bootstrapDeviceAuth(t *testing.T) (
	*services.DeviceAuthService,
	*services.SessionService,
	*storage.Pool,
	*storage.LocalUser,
) {
	t.Helper()
	dbDSN := os.Getenv("TEST_DATABASE_URL")
	if dbDSN == "" {
		t.Skip("TEST_DATABASE_URL is required; skipping")
	}

	ctx := t.Context()
	storageCfg := storage.Config{DSN: dbDSN, MaxConns: 10, ConnLifetime: 5 * time.Minute}
	if err := storage.Migrate(ctx, storageCfg); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	pool, err := storage.Open(ctx, storageCfg)
	if err != nil {
		t.Fatalf("Open storage: %v", err)
	}
	t.Cleanup(pool.Close)

	const truncate = `
		TRUNCATE TABLE
			audit_events, device_authorizations, sessions, user_roles, local_users
		RESTART IDENTITY CASCADE`
	if _, err := pool.Exec(ctx, truncate); err != nil {
		t.Fatalf("truncate: %v", err)
	}

	hash, err := bcrypt.GenerateFromPassword([]byte("seedpw"), 10)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	users := storage.NewLocalUsers(pool)
	owner := &storage.LocalUser{
		Email:        "device-owner@example.com",
		PasswordHash: hash,
		DisplayName:  "Owner",
	}
	if err := users.Create(ctx, owner); err != nil {
		t.Fatalf("create owner: %v", err)
	}

	sessions := services.NewSessionService(storage.NewSessions(pool), storage.NewAuditEvents(pool))
	svc := services.NewDeviceAuthService(
		storage.NewDeviceAuthorizations(pool),
		sessions,
		storage.NewAuditEvents(pool),
	).WithPolicy(fastPoll())
	return svc, sessions, pool, owner
}

func TestDeviceAuth_HappyPathIssuesADeviceSession(t *testing.T) {
	svc, sessions, pool, owner := bootstrapDeviceAuth(t)
	ctx := t.Context()

	started, err := svc.Start(ctx, "mcp-server", []string{"secret.list", "secret.request"})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if started.DeviceCode == "" || started.UserCode == "" {
		t.Fatal("Start returned an empty code")
	}

	// The approval page can see it while it is pending.
	row, err := svc.Lookup(ctx, owner.ID, started.UserCode)
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if row.ClientName != "mcp-server" {
		t.Fatalf("client name = %q, want mcp-server", row.ClientName)
	}

	if err := svc.Decide(ctx, started.UserCode, owner.ID, true); err != nil {
		t.Fatalf("Decide: %v", err)
	}

	issued, err := svc.Poll(ctx, started.DeviceCode, "198.51.100.7", "mcp/0.1")
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if issued.Session.UserID != owner.ID {
		t.Fatalf("session user = %s, want %s", issued.Session.UserID, owner.ID)
	}
	if issued.Session.Kind != storage.SessionKindDevice {
		t.Fatalf("session kind = %q, want device", issued.Session.Kind)
	}

	// The issued token validates like any other session.
	got, err := sessions.Validate(ctx, issued.CookieValue)
	if err != nil {
		t.Fatalf("Validate the issued session: %v", err)
	}
	if got.ID != issued.Session.ID {
		t.Fatalf("validated session %s, want %s", got.ID, issued.Session.ID)
	}

	var state string
	var sessionID *uuid.UUID
	if err := pool.QueryRow(ctx,
		`SELECT state, session_id FROM device_authorizations`,
	).Scan(&state, &sessionID); err != nil {
		t.Fatalf("read row: %v", err)
	}
	if state != "redeemed" {
		t.Fatalf("state = %q, want redeemed", state)
	}
	if sessionID == nil || *sessionID != issued.Session.ID {
		t.Fatal("redeemed row does not name the session it produced")
	}
}

func TestDeviceAuth_PollBeforeAnyDecisionIsPending(t *testing.T) {
	svc, _, _, _ := bootstrapDeviceAuth(t)
	ctx := t.Context()

	started, err := svc.Start(ctx, "mcp-server", nil)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if _, err := svc.Poll(ctx, started.DeviceCode, "", ""); !errors.Is(err, services.ErrDeviceAuthPending) {
		t.Fatalf("Poll err = %v, want ErrDeviceAuthPending", err)
	}
}

func TestDeviceAuth_DeniedFlowReportsAccessDenied(t *testing.T) {
	svc, _, _, owner := bootstrapDeviceAuth(t)
	ctx := t.Context()

	started, err := svc.Start(ctx, "mcp-server", nil)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := svc.Decide(ctx, started.UserCode, owner.ID, false); err != nil {
		t.Fatalf("Decide: %v", err)
	}
	if _, err := svc.Poll(ctx, started.DeviceCode, "", ""); !errors.Is(err, services.ErrDeviceAuthDenied) {
		t.Fatalf("Poll err = %v, want ErrDeviceAuthDenied", err)
	}
}

func TestDeviceAuth_PollingFasterThanTheIntervalSlowsDown(t *testing.T) {
	svc, _, _, _ := bootstrapDeviceAuth(t)
	ctx := t.Context()
	svc.WithPolicy(services.DeviceAuthPolicy{CodeTTL: 10 * time.Minute, PollInterval: time.Hour})

	started, err := svc.Start(ctx, "mcp-server", nil)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	// First poll sets last_polled_at.
	if _, err := svc.Poll(ctx, started.DeviceCode, "", ""); !errors.Is(err, services.ErrDeviceAuthPending) {
		t.Fatalf("first Poll err = %v, want ErrDeviceAuthPending", err)
	}
	// Second, immediately after, is inside the interval.
	if _, err := svc.Poll(ctx, started.DeviceCode, "", ""); !errors.Is(err, services.ErrDeviceAuthSlowDown) {
		t.Fatalf("second Poll err = %v, want ErrDeviceAuthSlowDown", err)
	}
}

func TestDeviceAuth_LapsedCodeIsRefusedEverywhere(t *testing.T) {
	svc, _, pool, owner := bootstrapDeviceAuth(t)
	ctx := t.Context()

	started, err := svc.Start(ctx, "mcp-server", nil)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	// Backdate past its deadline without touching `state`, so the test
	// proves the read paths trust the clock rather than the sweeper.
	if _, err := pool.Exec(ctx,
		`UPDATE device_authorizations SET expires_at = NOW() - INTERVAL '1 second'`,
	); err != nil {
		t.Fatalf("backdate: %v", err)
	}

	if _, err := svc.Lookup(ctx, owner.ID, started.UserCode); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("Lookup err = %v, want ErrNotFound", err)
	}
	if err := svc.Decide(ctx, started.UserCode, owner.ID, true); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("Decide err = %v, want ErrNotFound", err)
	}
	if _, err := svc.Poll(ctx, started.DeviceCode, "", ""); !errors.Is(err, services.ErrDeviceAuthExpired) {
		t.Fatalf("Poll err = %v, want ErrDeviceAuthExpired", err)
	}
}

func TestDeviceAuth_RedeemIsSingleShot(t *testing.T) {
	svc, _, _, owner := bootstrapDeviceAuth(t)
	ctx := t.Context()

	started, err := svc.Start(ctx, "mcp-server", nil)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := svc.Decide(ctx, started.UserCode, owner.ID, true); err != nil {
		t.Fatalf("Decide: %v", err)
	}
	if _, err := svc.Poll(ctx, started.DeviceCode, "", ""); err != nil {
		t.Fatalf("first Poll: %v", err)
	}
	if _, err := svc.Poll(ctx, started.DeviceCode, "", ""); !errors.Is(err, services.ErrDeviceAuthExpired) {
		t.Fatalf("second Poll err = %v, want ErrDeviceAuthExpired", err)
	}
}

func TestDeviceAuth_ConcurrentPollsIssueExactlyOneLiveSession(t *testing.T) {
	svc, _, pool, owner := bootstrapDeviceAuth(t)
	ctx := t.Context()

	started, err := svc.Start(ctx, "mcp-server", nil)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := svc.Decide(ctx, started.UserCode, owner.ID, true); err != nil {
		t.Fatalf("Decide: %v", err)
	}

	const racers = 6
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		winners int
	)
	wg.Add(racers)
	for i := 0; i < racers; i++ {
		go func() {
			defer wg.Done()
			if _, err := svc.Poll(context.Background(), started.DeviceCode, "", ""); err == nil {
				mu.Lock()
				winners++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	if winners != 1 {
		t.Fatalf("%d polls succeeded, want exactly 1", winners)
	}
	// Any session the losers minted must have been revoked before it
	// could be handed out, so only one live session exists.
	var live int
	if err := pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM sessions WHERE kind = 'device' AND revoked_at IS NULL`,
	).Scan(&live); err != nil {
		t.Fatalf("count sessions: %v", err)
	}
	if live != 1 {
		t.Fatalf("%d live device sessions, want 1", live)
	}
}

func TestDeviceAuth_CodesAreNeverStoredInPlaintext(t *testing.T) {
	svc, _, pool, _ := bootstrapDeviceAuth(t)
	ctx := t.Context()

	started, err := svc.Start(ctx, "mcp-server", nil)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	for _, probe := range []struct {
		name string
		code string
	}{
		{"device_code", started.DeviceCode},
		{"user_code", services.NormalizeUserCode(started.UserCode)},
	} {
		var hits int
		if err := pool.QueryRow(ctx, `
			SELECT COUNT(*) FROM device_authorizations
			WHERE POSITION($1::bytea IN device_code_hash) > 0
			   OR POSITION($1::bytea IN user_code_hash) > 0`,
			[]byte(probe.code),
		).Scan(&hits); err != nil {
			t.Fatalf("scan for %s: %v", probe.name, err)
		}
		if hits != 0 {
			t.Fatalf("%s appears in a stored hash column", probe.name)
		}
		var auditHits int
		if err := pool.QueryRow(ctx,
			`SELECT COUNT(*) FROM audit_events WHERE metadata::text LIKE '%' || $1 || '%'`,
			probe.code,
		).Scan(&auditHits); err != nil {
			t.Fatalf("scan audit for %s: %v", probe.name, err)
		}
		if auditHits != 0 {
			t.Fatalf("%s appears in audit metadata", probe.name)
		}
	}
}

func TestDeviceAuth_UserCodeToleratesHowPeopleType(t *testing.T) {
	svc, _, _, owner := bootstrapDeviceAuth(t)
	ctx := t.Context()

	started, err := svc.Start(ctx, "mcp-server", nil)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	bare := services.NormalizeUserCode(started.UserCode)
	for _, typed := range []string{
		started.UserCode,
		strings.ToLower(started.UserCode),
		bare,
		" " + strings.ToLower(bare[:4]) + " " + bare[4:] + " ",
	} {
		if _, err := svc.Lookup(ctx, owner.ID, typed); err != nil {
			t.Fatalf("Lookup(%q): %v", typed, err)
		}
	}
}

func TestDeviceAuth_UnknownDeviceCodeIsReportedAsExpired(t *testing.T) {
	svc, _, _, _ := bootstrapDeviceAuth(t)
	if _, err := svc.Poll(t.Context(), "not-a-real-device-code", "", ""); !errors.Is(err, services.ErrDeviceAuthExpired) {
		t.Fatalf("Poll err = %v, want ErrDeviceAuthExpired", err)
	}
}

func TestDeviceAuth_DeviceSessionOutlivesABrowserSession(t *testing.T) {
	svc, sessions, _, owner := bootstrapDeviceAuth(t)
	ctx := t.Context()

	browser, err := sessions.Issue(ctx, owner.ID, "", "")
	if err != nil {
		t.Fatalf("Issue browser session: %v", err)
	}

	started, err := svc.Start(ctx, "mcp-server", nil)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := svc.Decide(ctx, started.UserCode, owner.ID, true); err != nil {
		t.Fatalf("Decide: %v", err)
	}
	device, err := svc.Poll(ctx, started.DeviceCode, "", "")
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}

	if !device.AbsoluteExpiry.After(browser.AbsoluteExpiry) {
		t.Fatalf("device expiry %s is not after browser expiry %s",
			device.AbsoluteExpiry, browser.AbsoluteExpiry)
	}
	// A device session is bounded by its absolute lifetime alone, so
	// the idle deadline must not bite first.
	if device.Session.IdleExpiresAt.Before(device.Session.ExpiresAt) {
		t.Fatalf("idle expiry %s precedes absolute expiry %s",
			device.Session.IdleExpiresAt, device.Session.ExpiresAt)
	}
}

// Deleting a user cascades to their sessions, which nulls the
// reference a redeemed authorization holds. The row must survive that
// rather than blocking the delete: an account that once approved a
// device has to stay deletable, and the audit trail is what keeps the
// identity.
func TestDeviceAuth_DeletingTheApproverLeavesTheTrail(t *testing.T) {
	svc, _, pool, owner := bootstrapDeviceAuth(t)
	ctx := t.Context()

	started, err := svc.Start(ctx, "mcp-server", nil)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := svc.Decide(ctx, started.UserCode, owner.ID, true); err != nil {
		t.Fatalf("Decide: %v", err)
	}
	if _, err := svc.Poll(ctx, started.DeviceCode, "", ""); err != nil {
		t.Fatalf("Poll: %v", err)
	}

	if _, err := pool.Exec(ctx, `DELETE FROM local_users WHERE id = $1`, owner.ID); err != nil {
		t.Fatalf("delete the approver: %v", err)
	}

	var (
		state     string
		decidedBy *uuid.UUID
		sessionID *uuid.UUID
		decidedAt *time.Time
	)
	if err := pool.QueryRow(ctx,
		`SELECT state, decided_by, session_id, decided_at FROM device_authorizations`,
	).Scan(&state, &decidedBy, &sessionID, &decidedAt); err != nil {
		t.Fatalf("read row after delete: %v", err)
	}
	if state != "redeemed" {
		t.Fatalf("state = %q, want redeemed", state)
	}
	if decidedBy != nil || sessionID != nil {
		t.Fatal("references survived a delete that should have nulled them")
	}
	if decidedAt == nil {
		t.Fatal("decided_at was lost; the row no longer records when it was ruled on")
	}
}

func TestDeviceAuth_LookupIsRateLimitedPerAccount(t *testing.T) {
	redisURL := os.Getenv("TEST_REDIS_URL")
	if redisURL == "" {
		t.Skip("TEST_REDIS_URL is required; skipping")
	}
	svc, _, _, owner := bootstrapDeviceAuth(t)
	ctx := t.Context()

	rt, err := runtime.Open(ctx, runtime.Config{
		URL: redisURL, PoolSize: 4, Namespace: "device-auth-test-" + uuid.NewString(),
	})
	if err != nil {
		t.Fatalf("Open runtime: %v", err)
	}
	t.Cleanup(func() { _ = rt.Close() })

	svc.WithLimiter(rt).WithPolicy(services.DeviceAuthPolicy{
		CodeTTL: 10 * time.Minute, PollInterval: time.Nanosecond,
		LookupLimit: 3, LookupWindow: time.Minute,
	})

	// Three misses are spent, the fourth is throttled. Misses count:
	// the budget exists to stop a search, so a wrong guess must cost
	// the same as a right one.
	for i := 0; i < 3; i++ {
		if _, err := svc.Lookup(ctx, owner.ID, "BCDF-GHJK"); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("attempt %d err = %v, want ErrNotFound", i+1, err)
		}
	}
	if _, err := svc.Lookup(ctx, owner.ID, "BCDF-GHJK"); !errors.Is(err, services.ErrDeviceAuthTooManyAttempts) {
		t.Fatalf("fourth attempt err = %v, want ErrDeviceAuthTooManyAttempts", err)
	}
}

// api#375: a client may ask for less than the device-session ceiling
// but never more. What Start persists is what the approval page shows
// the person, so it has to be truthful about the most this session
// could ever do.
func TestDeviceAuth_RequestedScopeIsClampedToTheCeiling(t *testing.T) {
	svc, _, _, owner := bootstrapDeviceAuth(t)
	ctx := t.Context()

	cases := []struct {
		name  string
		asked []string
		want  []string
	}{
		{
			name:  "an over-ask is clamped to the permitted subset",
			asked: []string{"secret.list", "secret.approve", "role.edit", "agent.mint"},
			want:  []string{"secret.list"},
		},
		{
			name:  "asking for less than the ceiling is honoured",
			asked: []string{"audit.read"},
			want:  []string{"audit.read"},
		},
		{
			name:  "an ask made entirely of denied permissions records no scope",
			asked: []string{"secret.approve", "policy.edit"},
			want:  nil,
		},
		{
			name:  "no ask records no scope",
			asked: nil,
			want:  nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			started, err := svc.Start(ctx, "mcp-server", tc.asked)
			if err != nil {
				t.Fatalf("Start: %v", err)
			}
			row, err := svc.Lookup(ctx, owner.ID, started.UserCode)
			if err != nil {
				t.Fatalf("Lookup: %v", err)
			}
			if len(row.RequestedScope) != len(tc.want) {
				t.Fatalf("stored scope = %v, want %v", row.RequestedScope, tc.want)
			}
			for i := range tc.want {
				if row.RequestedScope[i] != tc.want[i] {
					t.Fatalf("stored scope = %v, want %v", row.RequestedScope, tc.want)
				}
			}
			// Whatever survived must be on the ceiling. This is the
			// invariant the clamp exists to hold.
			for _, p := range row.RequestedScope {
				if !auth.PermittedForDeviceSession(auth.Permission(p)) {
					t.Errorf("stored scope contains %q, which is off the device ceiling", p)
				}
			}
		})
	}
}
