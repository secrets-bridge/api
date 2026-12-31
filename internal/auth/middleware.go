package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"

	"github.com/secrets-bridge/api/internal/middleware"
	"github.com/secrets-bridge/api/pkg/storage"
)

// Resolver loads the effective permissions an identity holds. The
// returned slice may contain duplicates (one row per user_role x
// permission pair); callers iterate-and-match instead of de-duping.
//
// Wired off the user_roles + roles repositories in main; tests inject
// a stub.
type Resolver interface {
	Resolve(ctx context.Context, userID string) ([]Grant, error)
}

// Grant is one effective (permission, scope) pair from a single
// user_role row. `Scope` is the assignment's scope verbatim; an empty
// map means global.
type Grant struct {
	Permission string
	Scope      map[string]string
}

// RepoResolver is the production Resolver. It loads every user_role
// for the identity, then fans out each role's permissions list. No
// caching today — the table is small.
type RepoResolver struct {
	userRoles storage.UserRoleRepository
	roles     storage.RoleRepository
}

// NewRepoResolver wires the production resolver.
func NewRepoResolver(ur storage.UserRoleRepository, r storage.RoleRepository) *RepoResolver {
	return &RepoResolver{userRoles: ur, roles: r}
}

// Resolve implements Resolver.
func (r *RepoResolver) Resolve(ctx context.Context, userID string) ([]Grant, error) {
	urs, err := r.userRoles.ListByUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("auth: list user_roles for %q: %w", userID, err)
	}
	out := make([]Grant, 0, len(urs)*2)
	for _, ur := range urs {
		// Fail closed on a malformed stored scope (API-N-06): the grant
		// covers nothing. Every guard reads an empty scope as global, so
		// letting a bad value collapse to {} would hand out global access.
		if ur.ScopeMalformed {
			slog.WarnContext(ctx, "auth: ignoring user_role with a non-object scope", "user_role_id", ur.ID.String())
			continue
		}
		scope, ok := grantScopeStrings(ur.Scope)
		if !ok {
			slog.WarnContext(ctx, "auth: ignoring user_role with a malformed scope value", "user_role_id", ur.ID.String())
			continue
		}
		role, err := r.roles.Get(ctx, ur.RoleID)
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				continue // stale assignment; skip
			}
			return nil, fmt.Errorf("auth: load role %s: %w", ur.RoleID, err)
		}
		for _, p := range role.Permissions {
			out = append(out, Grant{Permission: p, Scope: scope})
		}
	}
	return out, nil
}

// ScopeFn produces a request scope from the Fiber ctx. Common
// implementations (`ScopeFromQuery`, `ScopeFromJSONBody`) live below;
// handlers that need bespoke shapes can define their own.
type ScopeFn func(c fiber.Ctx) (map[string]string, error)

// Require returns a middleware that gates the next handler on the
// caller holding `perm` at GLOBAL scope (unscoped assignment).
//
// Use this for admin actions that aren't tenancy-scoped (e.g.
// role.edit, workflow.edit, integration.edit). For tenancy-scoped
// permissions (secret.request, secret.approve), use RequireScoped.
func Require(perm Permission, r Resolver) fiber.Handler {
	if r == nil {
		panic("auth: Require called with nil Resolver")
	}
	return func(c fiber.Ctx) error {
		userID, ok := IdentityFromContext(c.Context())
		if !ok {
			return fiber.NewError(fiber.StatusUnauthorized, "authentication required")
		}
		// api#375: refuse and audit before the grant check, where the
		// attempted permission is still known. The CeilingResolver has
		// already filtered the grants, so this names the refusal rather
		// than creating it.
		if err := refuseIfBeyondDeviceCeiling(c, perm); err != nil {
			return err
		}
		grants, err := r.Resolve(c.Context(), userID)
		if err != nil {
			return fiber.NewError(fiber.StatusInternalServerError, err.Error())
		}
		for _, g := range grants {
			if g.Permission == string(perm) && len(g.Scope) == 0 {
				return c.Next()
			}
		}
		return fiber.NewError(fiber.StatusForbidden,
			fmt.Sprintf("missing permission %q (global scope)", perm))
	}
}

// RequireAny returns a middleware that gates the next handler on the
// caller holding `perm` AT ANY SCOPE (global, project, team, or any
// other key). Use this for read-only "directory" endpoints where the
// data isn't tenancy-scoped but the catalog should not be exposed to
// users who don't hold the permission at all.
//
// Example: GET /workflows/scoped-policy-authorable (R-follow-up #1,
// api#118) lists workflows opted into the scoped policy author
// surface; only callers who hold policy.author somewhere should see
// the list. The actual project coverage check runs at the POST/PUT
// /projects/:id/policy-rules surface, not here.
func RequireAny(perm Permission, r Resolver) fiber.Handler {
	if r == nil {
		panic("auth: RequireAny called with nil Resolver")
	}
	return func(c fiber.Ctx) error {
		userID, ok := IdentityFromContext(c.Context())
		if !ok {
			return fiber.NewError(fiber.StatusUnauthorized, "authentication required")
		}
		// api#375: refuse and audit before the grant check, where the
		// attempted permission is still known. The CeilingResolver has
		// already filtered the grants, so this names the refusal rather
		// than creating it.
		if err := refuseIfBeyondDeviceCeiling(c, perm); err != nil {
			return err
		}
		grants, err := r.Resolve(c.Context(), userID)
		if err != nil {
			return fiber.NewError(fiber.StatusInternalServerError, err.Error())
		}
		for _, g := range grants {
			if g.Permission == string(perm) {
				return c.Next()
			}
		}
		return fiber.NewError(fiber.StatusForbidden,
			fmt.Sprintf("missing permission %q", perm))
	}
}

// RequireAnyOf returns a middleware that gates the next handler on the
// caller holding AT LEAST ONE of `perms` at any scope. It is a coarse
// route-level gate for endpoints whose exact permission depends on the
// request (e.g. the cross-team verify lane: secret.approve for the
// source vote, secret.security.approve for the security vote); the
// handler/service still enforces the precise permission and scope.
func RequireAnyOf(r Resolver, perms ...Permission) fiber.Handler {
	if r == nil {
		panic("auth: RequireAnyOf called with nil Resolver")
	}
	if len(perms) == 0 {
		panic("auth: RequireAnyOf called with no permissions")
	}
	return func(c fiber.Ctx) error {
		userID, ok := IdentityFromContext(c.Context())
		if !ok {
			return fiber.NewError(fiber.StatusUnauthorized, "authentication required")
		}
		// api#375: refuse and audit before the grant check, where the
		// attempted permission is still known. The CeilingResolver has
		// already filtered the grants, so this names the refusal rather
		// than creating it.
		if err := refuseIfBeyondDeviceCeiling(c, perms...); err != nil {
			return err
		}
		grants, err := r.Resolve(c.Context(), userID)
		if err != nil {
			return fiber.NewError(fiber.StatusInternalServerError, err.Error())
		}
		for _, g := range grants {
			for _, p := range perms {
				if g.Permission == string(p) {
					return c.Next()
				}
			}
		}
		return fiber.NewError(fiber.StatusForbidden, "missing permission")
	}
}

// RequireAnyOfGlobal returns a middleware that gates the next handler
// on the caller holding AT LEAST ONE of `perms` at GLOBAL scope (an
// empty scope), the same scope rule as Require. Use it for routes that
// accept more than one admin permission but expose data that isn't
// tenancy-scoped, such as the user directory: a team- or project-scoped
// grant of the same permission must not unlock it.
func RequireAnyOfGlobal(r Resolver, perms ...Permission) fiber.Handler {
	if r == nil {
		panic("auth: RequireAnyOfGlobal called with nil Resolver")
	}
	if len(perms) == 0 {
		panic("auth: RequireAnyOfGlobal called with no permissions")
	}
	return func(c fiber.Ctx) error {
		userID, ok := IdentityFromContext(c.Context())
		if !ok {
			return fiber.NewError(fiber.StatusUnauthorized, "authentication required")
		}
		// api#375: refuse and audit before the grant check, where the
		// attempted permission is still known. The CeilingResolver has
		// already filtered the grants, so this names the refusal rather
		// than creating it.
		if err := refuseIfBeyondDeviceCeiling(c, perms...); err != nil {
			return err
		}
		held, err := HoldsAnyGlobal(c.Context(), r, userID, perms...)
		if err != nil {
			return fiber.NewError(fiber.StatusInternalServerError, err.Error())
		}
		if !held {
			return fiber.NewError(fiber.StatusForbidden, "missing permission (global scope)")
		}
		return c.Next()
	}
}

// HoldsAnyGlobal reports whether userID holds at least one of perms at
// GLOBAL scope (an empty scope), the rule RequireAnyOfGlobal enforces.
// For handlers that change what they return, rather than refuse, by
// the caller's permissions.
func HoldsAnyGlobal(ctx context.Context, r Resolver, userID string, perms ...Permission) (bool, error) {
	grants, err := r.Resolve(ctx, userID)
	if err != nil {
		return false, err
	}
	for _, g := range grants {
		if len(g.Scope) != 0 {
			continue
		}
		for _, p := range perms {
			if g.Permission == string(p) {
				return true, nil
			}
		}
	}
	return false, nil
}

// RequireWhen applies guard only to requests for which when is true,
// and lets the rest through. For a route where one option needs a
// further permission, such as DELETE /workflows/:id deleting the
// policy rules with it.
func RequireWhen(when func(fiber.Ctx) bool, guard fiber.Handler) fiber.Handler {
	if when == nil || guard == nil {
		panic("auth: RequireWhen called with a nil condition or guard")
	}
	return func(c fiber.Ctx) error {
		if when(c) {
			return guard(c)
		}
		return c.Next()
	}
}

// Holds reports whether the caller holds perm at any scope, for
// RequireWhen. A failed lookup counts as held, so the guard still runs.
func Holds(perm Permission, r Resolver) func(fiber.Ctx) bool {
	if r == nil {
		panic("auth: Holds called with nil Resolver")
	}
	return func(c fiber.Ctx) bool {
		userID, ok := IdentityFromContext(c.Context())
		if !ok {
			return true
		}
		grants, err := r.Resolve(c.Context(), userID)
		if err != nil {
			return true
		}
		for _, g := range grants {
			if g.Permission == string(perm) {
				return true
			}
		}
		return false
	}
}

// RecordActorRoles puts the caller's role assignments on the request
// context, so every audit row the write goes on to emit records what
// the actor held at the time (api#192). A failed lookup
// refuses the write: these rows are the record of who gave what to
// whom.
func RecordActorRoles(repo storage.UserRoleRepository) fiber.Handler {
	if repo == nil {
		panic("auth: RecordActorRoles called with nil repository")
	}
	return func(c fiber.Ctx) error {
		userID, ok := IdentityFromContext(c.Context())
		if !ok {
			return fiber.NewError(fiber.StatusUnauthorized, "authentication required")
		}
		roles, err := repo.ListByUser(c.Context(), userID)
		if err != nil {
			return fiber.NewError(fiber.StatusInternalServerError, err.Error())
		}
		c.SetContext(storage.WithAuditActorRoles(c.Context(), roles))
		return c.Next()
	}
}

// RequireScoped returns a middleware that gates the next handler on
// the caller holding `perm` AT A SCOPE COVERING THE REQUEST.
//
// The handler-supplied `ScopeFn` extracts the request scope (from
// query, body, path params, etc.); the middleware finds a Grant whose
// scope `scopeCovers` the request.
//
// A Grant with an empty scope (unscoped assignment) covers every
// request — operators with global admin can do anything.
func RequireScoped(perm Permission, scope ScopeFn, r Resolver) fiber.Handler {
	if r == nil {
		panic("auth: RequireScoped called with nil Resolver")
	}
	if scope == nil {
		panic("auth: RequireScoped called with nil ScopeFn")
	}
	return func(c fiber.Ctx) error {
		userID, ok := IdentityFromContext(c.Context())
		if !ok {
			return fiber.NewError(fiber.StatusUnauthorized, "authentication required")
		}
		// api#375: refuse and audit before the grant check, where the
		// attempted permission is still known. The CeilingResolver has
		// already filtered the grants, so this names the refusal rather
		// than creating it.
		if err := refuseIfBeyondDeviceCeiling(c, perm); err != nil {
			return err
		}
		reqScope, err := scope(c)
		if err != nil {
			return fiber.NewError(fiber.StatusBadRequest, err.Error())
		}
		grants, err := r.Resolve(c.Context(), userID)
		if err != nil {
			return fiber.NewError(fiber.StatusInternalServerError, err.Error())
		}
		for _, g := range grants {
			if g.Permission == string(perm) && scopeCovers(g.Scope, reqScope) {
				return c.Next()
			}
		}
		return fiber.NewError(fiber.StatusForbidden,
			fmt.Sprintf("missing permission %q for the requested scope", perm))
	}
}

// scopeCovers reports whether `user` is a superset-or-equal of
// `request`: every key present in `user` must match (or, for the
// special `secret_ref_prefix` key, prefix-match) the value in
// `request`. Keys absent from `user` are wildcards.
//
// An empty `user` map covers EVERY request (global admin).
//
// Mirrors the policy engine's selector semantics in services so
// scope semantics are consistent across the platform.
func scopeCovers(user, request map[string]string) bool {
	for k, want := range user {
		got := request[k]
		if k == "secret_ref_prefix" {
			if !strings.HasPrefix(got, want) {
				return false
			}
			continue
		}
		if got != want {
			return false
		}
	}
	return true
}

// IdentityFromContext returns the user_id stored on the context by
// the (real or stub) auth middleware. `ok` is false when no identity
// has been resolved (callers should treat that as 401).
//
// The middleware writes the identity into `middleware.CtxKeyActor`;
// the legacy stub wrote the literal string "anonymous" there, which
// IS a non-empty value — so callers that want STRONG identity should
// also reject `"anonymous"`. Today both the stub upgrade and the
// future OIDC swap will store a real opaque user_id.
func IdentityFromContext(ctx context.Context) (string, bool) {
	v, ok := ctx.Value(middleware.CtxKeyActor).(string)
	if !ok || v == "" || v == "anonymous" {
		return "", false
	}
	return v, true
}

// --- common ScopeFn helpers -----------------------------------------

// ScopeFromQuery builds a request scope from query parameters. Pass
// the query keys you care about; absent keys are skipped (not added
// to the request scope, so they don't narrow the match).
func ScopeFromQuery(keys ...string) ScopeFn {
	return func(c fiber.Ctx) (map[string]string, error) {
		out := map[string]string{}
		for _, k := range keys {
			if v := c.Query(k); v != "" {
				out[k] = v
			}
		}
		return out, nil
	}
}

// ScopeFromJSONBody pulls scope fields from the request body. Useful
// for POST /requests where the request scope is in the body shape
// itself.
//
// NOTE: Fiber's body parser consumes the request body once. If a
// downstream handler also calls c.Bind().JSON(...), the body has
// already been read but Fiber's Bind buffers it, so reads are safe.
func ScopeFromJSONBody(keys ...string) ScopeFn {
	return func(c fiber.Ctx) (map[string]string, error) {
		var body map[string]any
		if err := c.Bind().JSON(&body); err != nil {
			return nil, fmt.Errorf("invalid JSON body")
		}
		out := map[string]string{}
		for _, k := range keys {
			if v, ok := body[k]; ok {
				switch t := v.(type) {
				case string:
					if t != "" {
						out[k] = t
					}
				case uuid.UUID:
					out[k] = t.String()
				}
			}
		}
		return out, nil
	}
}

// AuditActor names who caused an action, for the audit log's actor
// column, from the request context (API-15):
//
//	"user:<id>"          an authenticated user (session cookie, or the dev-only X-User-Id header)
//	"agent:<id>"         an agent authenticated by AgentAuth
//	"anonymous"          an HTTP request with no identity
//	"system:background"  no request identity at all (boot, background work)
//
// Subsystems that act on their own write their own "system:<kind>"
// (system:oidc, system:request-lifecycle, system:migration).
//
// It is the single place audit actors are derived from a context, so a
// row never says "admin" or a bare id that the audit UI can't resolve.
func AuditActor(ctx context.Context) string {
	if id, ok := IdentityFromContext(ctx); ok {
		return "user:" + id
	}
	if agentID, ok := middleware.AgentIDFromContext(ctx); ok {
		return "agent:" + agentID.String()
	}
	if gatewayID, ok := middleware.GatewayIDFromContext(ctx); ok {
		return "gateway:" + gatewayID.String()
	}
	if _, inRequest := ctx.Value(middleware.CtxKeyActor).(string); inRequest {
		return "anonymous"
	}
	return "system:background"
}
