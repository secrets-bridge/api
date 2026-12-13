package handlers

import (
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"

	"github.com/secrets-bridge/api/internal/middleware"
	"github.com/secrets-bridge/api/pkg/runtime"
	"github.com/secrets-bridge/api/pkg/storage"
)

// Tests for skills#113: a refused Gateway admin write is audited, but a
// loop of refusals from one caller is folded into one row per
// (actor, action, error_kind) per window, with suppressed_count.

// denyAuditRepo records appended events. Only Append is used.
type denyAuditRepo struct {
	storage.AuditEventRepository
	mu   sync.Mutex
	rows []*storage.AuditEvent
}

func (r *denyAuditRepo) Append(_ context.Context, evt *storage.AuditEvent) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rows = append(r.rows, evt)
	return nil
}

func (r *denyAuditRepo) snapshot() []*storage.AuditEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*storage.AuditEvent(nil), r.rows...)
}

// denyApp mounts the deny audit in front of a guard that refuses with
// status, as the caller actor.
func denyApp(repo storage.AuditEventRepository, rdb *runtime.Client, actor string, status int) *fiber.App {
	app := fiber.New()
	app.Post("/admin/gateways/:id/connectors/:cid/approve",
		func(c fiber.Ctx) error {
			c.SetContext(context.WithValue(c.Context(), middleware.CtxKeyActor, actor))
			return c.Next()
		},
		AuditGatewayDenied(repo, rdb, "gateway.connector.approved", GatewayDenyApprove),
		func(fiber.Ctx) error { return fiber.NewError(status, "permission gateway.bind required") },
	)
	return app
}

func postDeny(t *testing.T, app *fiber.App) {
	t.Helper()
	path := fmt.Sprintf("/admin/gateways/%s/connectors/%s/approve", uuid.New(), uuid.New())
	resp, err := app.Test(httptest.NewRequest(fiber.MethodPost, path, nil))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
}

func denyTestRedis(t *testing.T) *runtime.Client {
	t.Helper()
	url := os.Getenv("TEST_REDIS_URL")
	if url == "" {
		t.Skip("TEST_REDIS_URL required; skipping")
	}
	rdb, err := runtime.Open(t.Context(), runtime.Config{
		URL: url, PoolSize: 4, Namespace: fmt.Sprintf("sb-denyaudit-%d", time.Now().UnixNano()),
	})
	if err != nil {
		t.Fatalf("redis: %v", err)
	}
	t.Cleanup(func() { _ = rdb.Close() })
	return rdb
}

func TestAuditGatewayDenied_FoldsALoopOfRefusals(t *testing.T) {
	rdb := denyTestRedis(t)
	repo := &denyAuditRepo{}
	app := denyApp(repo, rdb, "user-flood", fiber.StatusForbidden)
	for range 25 {
		postDeny(t, app)
	}
	rows := repo.snapshot()
	if len(rows) != 1 {
		t.Fatalf("rows = %d, want 1 for 25 refusals in one window", len(rows))
	}
	r := rows[0]
	if r.Status != storage.AuditStatusDenied || r.Action != "gateway.connector.approved" || r.Actor != "user:user-flood" {
		t.Fatalf("row = %+v", r)
	}
	if r.Metadata["error_kind"] != "permission_denied" || r.Metadata["rollup_window_seconds"] != 60 {
		t.Fatalf("metadata = %v", r.Metadata)
	}
	if _, ok := r.Metadata["suppressed_count"]; ok {
		t.Fatalf("first row of a slot carries suppressed_count: %v", r.Metadata)
	}

	// The next row for the slot reports what was folded.
	if err := rdb.Raw().Del(t.Context(), rdb.Key(gatewayDenyAuditKind, "user:user-flood:gateway.connector.approved:permission_denied")).Err(); err != nil {
		t.Fatal(err)
	}
	postDeny(t, app)
	rows = repo.snapshot()
	if len(rows) != 2 {
		t.Fatalf("rows = %d after the window, want 2", len(rows))
	}
	if got := rows[1].Metadata["suppressed_count"]; got != int64(24) {
		t.Fatalf("suppressed_count = %v, want 24", got)
	}
}

func TestAuditGatewayDenied_SlotsArePerActorAndKind(t *testing.T) {
	rdb := denyTestRedis(t)
	repo := &denyAuditRepo{}
	postDeny(t, denyApp(repo, rdb, "user-a", fiber.StatusForbidden))
	postDeny(t, denyApp(repo, rdb, "user-b", fiber.StatusForbidden))
	postDeny(t, denyApp(repo, rdb, "user-a", fiber.StatusNotFound))
	postDeny(t, denyApp(repo, rdb, "user-a", fiber.StatusForbidden))
	if rows := repo.snapshot(); len(rows) != 3 {
		t.Fatalf("rows = %d, want 3 (user-a 403, user-b 403, user-a 404)", len(rows))
	}
}

func TestAuditGatewayDenied_WithoutRedisWritesEveryRefusal(t *testing.T) {
	repo := &denyAuditRepo{}
	app := denyApp(repo, nil, "user-nocache", fiber.StatusForbidden)
	for range 3 {
		postDeny(t, app)
	}
	if rows := repo.snapshot(); len(rows) != 3 {
		t.Fatalf("rows = %d, want 3: auditability must not depend on Redis", len(rows))
	}
}

func TestAuditGatewayDenied_SuccessWritesNothing(t *testing.T) {
	repo := &denyAuditRepo{}
	app := fiber.New()
	app.Post("/admin/gateways/:id/connectors/:cid/approve",
		AuditGatewayDenied(repo, nil, "gateway.connector.approved", GatewayDenyApprove),
		func(c fiber.Ctx) error { return c.SendStatus(fiber.StatusNoContent) },
	)
	postDeny(t, app)
	if rows := repo.snapshot(); len(rows) != 0 {
		t.Fatalf("rows = %d, want 0 for a success", len(rows))
	}
}
