package auth

import (
	"context"
	"log/slog"
	"sort"

	"github.com/gofiber/fiber/v3"

	"github.com/secrets-bridge/api/internal/middleware"
	"github.com/secrets-bridge/api/pkg/storage"
)

// Device-session permission ceiling (api#375).
//
// A device session (storage.SessionKindDevice) is held by a headless
// client that completed a device authorization grant, and is driven by
// an AI assistant rather than by the person who authorized it. The
// person is not reading every tool call before it fires, so the session
// must be able to do strictly less than they can.
//
// The rule: a device session's effective permissions are the
// INTERSECTION of the user's own grants and the allowlist below.
// Anything off the allowlist is refused even when the user holds it,
// and anything the user does not hold is still refused. The ceiling
// narrows, it never grants.
//
// Two layers enforce it, both reading `deviceCeiling` so they cannot
// drift apart:
//
//   - CeilingResolver filters the grant list itself. Every guard in
//     this package consults a Resolver, so the filter covers all of
//     them, including Holds / HoldsAnyGlobal, which handlers use to
//     shape a response rather than to refuse it, and including any
//     guard added later. This is the boundary.
//   - refuseIfBeyondDeviceCeiling runs inside each guard, where the
//     attempted permission is known, to audit the refusal and give a
//     specific message. Without it the filtered grant list would still
//     produce a 403, but the audit row would not name what was tried.
//
// The check reads the session on every request rather than freezing a
// decision at issue time, so editing this list, or revoking a role,
// takes effect on sessions that already exist. No reissue needed.
//
// Adding an entry here is a security change: internal/archguard fails
// the build if any permission on the denied list below reaches the
// allowlist.

// deviceCeiling is the allowlist. A permission absent from this map is
// refused on a device session, so the map is fail-closed: a permission
// added to the catalog later is denied until someone deliberately lists
// it here.
var deviceCeiling = map[Permission]struct{}{
	// Read-only observability. Answering "what happened to my request"
	// is the whole point of the MCP surface (secrets-bridge/mcp#1).
	PermSecretList:  {},
	PermAuditRead:   {},
	PermAgentList:   {},
	PermGatewayList: {},

	// Submitting a request is safe to automate: it starts the approval
	// workflow rather than bypassing it, and a human still votes.
	PermSecretRequest: {},

	// Enqueuing a sync job moves no value by itself; the job runs under
	// the agent's own least-privilege credentials. No seed role carries
	// this, so it stays fail-closed unless an operator grants it.
	PermJobEnqueue: {},
}

// DeviceCeilingDenied lists the permissions that must never reach
// deviceCeiling, with the reason each is excluded. It is the
// machine-readable form of the table in api#375, and internal/archguard
// asserts the two lists stay disjoint.
//
// Note this is NOT the complete set of refusals. The ceiling is an
// allowlist, so every catalog permission missing from deviceCeiling is
// refused whether or not it appears here. This list names the ones
// where letting them through would be an outright security regression,
// so the guard can speak about them by name.
var DeviceCeilingDenied = map[Permission]string{
	PermSecretApprove:         "approval is the human control point the workflow exists to create",
	PermSecretSecurityApprove: "the security vote is a human control point for the same reason",
	PermSecretValueProvide:    "filling a value through a tool call puts the value in the transcript",
	PermSecretRevealDirect:    "bypasses the request trail; the collect path uses an approved request instead",
	PermPolicyAuthor:          "admin surface: an assistant-driven session does not reshape the control plane",
	PermPolicyEdit:            "admin surface",
	PermWorkflowEdit:          "admin surface",
	PermRoleEdit:              "admin surface",
	PermUserRoleEdit:          "admin surface",
	PermTeamEdit:              "admin surface",
	PermAuthSSOEdit:           "admin surface: it decides who can sign in at all",
	PermAgentMint:             "mints a credential",
	PermAgentRevoke:           "revokes a credential, taking the data plane offline",
	PermGatewayMint:           "mints a credential",
	PermGatewayRevoke:         "revokes a credential, taking the data plane offline",
}

// PermittedForDeviceSession reports whether perm is on the ceiling.
// Everything else is refused on a device session regardless of the
// user's grants.
func PermittedForDeviceSession(perm Permission) bool {
	_, ok := deviceCeiling[perm]
	return ok
}

// DeviceCeiling returns a copy of the allowlist, for callers that want
// to render or test it without being able to mutate the original.
func DeviceCeiling() []Permission {
	out := make([]Permission, 0, len(deviceCeiling))
	for p := range deviceCeiling {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// IntersectWithDeviceCeiling clamps a client-requested scope to the
// ceiling, preserving the caller's order and dropping duplicates and
// unknown strings. A client may ask for less than the ceiling but never
// more, so the result is what the approval screen shows the person and
// what the authorization row records.
//
// An empty or all-dropped request returns nil, which every caller reads
// as "the full ceiling, subject to the user's own grants", the same
// meaning an absent scope has in the device grant.
func IntersectWithDeviceCeiling(requested []string) []string {
	if len(requested) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(requested))
	out := make([]string, 0, len(requested))
	for _, r := range requested {
		if _, dup := seen[r]; dup {
			continue
		}
		if !PermittedForDeviceSession(Permission(r)) {
			continue
		}
		seen[r] = struct{}{}
		out = append(out, r)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// CeilingResolver decorates a Resolver so that a device session sees
// only the grants the ceiling permits. Non-device sessions pass
// through untouched, so wrapping the production resolver once at boot
// costs a session-kind read on requests that are not device-driven.
type CeilingResolver struct {
	inner Resolver
}

// NewCeilingResolver wraps inner. cmd/api wraps the RepoResolver with
// it once, so every guard inherits the ceiling rather than each route
// having to remember it.
func NewCeilingResolver(inner Resolver) *CeilingResolver {
	if inner == nil {
		panic("auth: NewCeilingResolver called with nil Resolver")
	}
	return &CeilingResolver{inner: inner}
}

// Resolve implements Resolver.
func (c *CeilingResolver) Resolve(ctx context.Context, userID string) ([]Grant, error) {
	grants, err := c.inner.Resolve(ctx, userID)
	if err != nil {
		return nil, err
	}
	if !IsDeviceSession(ctx) {
		return grants, nil
	}
	// A fresh slice, never a filter in place: the inner resolver may
	// return a cached or shared backing array, and truncating it would
	// corrupt what a browser session sees next.
	kept := make([]Grant, 0, len(grants))
	for _, g := range grants {
		if PermittedForDeviceSession(Permission(g.Permission)) {
			kept = append(kept, g)
		}
	}
	return kept, nil
}

// IsDeviceSession reports whether the request runs on a device session.
// False for a browser session, for agent and gateway auth, and for a
// request with no session at all, so the ceiling only ever narrows the
// device case.
func IsDeviceSession(ctx context.Context) bool {
	s := middleware.SessionFromContext(ctx)
	return s != nil && s.Kind == storage.SessionKindDevice
}

// AuditAppender is the slice of the audit repository this package
// needs to record a ceiling refusal.
type AuditAppender interface {
	Append(ctx context.Context, e *storage.AuditEvent) error
}

// deviceCeilingAuditor records ceiling refusals. It is package-level
// and set once at boot because the alternative, threading an appender
// through every guard, would touch every route registration in
// cmd/api. Nil until SetDeviceCeilingAuditor runs; refusals then still
// happen, they are just not audited, which keeps tests that construct
// a guard directly from needing an audit repository.
var deviceCeilingAuditor AuditAppender

// SetDeviceCeilingAuditor installs the appender ceiling refusals are
// written to. cmd/api calls it once during wiring.
func SetDeviceCeilingAuditor(a AuditAppender) { deviceCeilingAuditor = a }

// refuseIfBeyondDeviceCeiling returns a 403 when the request runs on a
// device session and EVERY permission the caller's guard would accept
// is off the ceiling. A guard that accepts several permissions is only
// refused when none of them is reachable: the route stays reachable
// through a permitted one, and the guard's own grant loop (reading the
// already-filtered list) decides that case.
//
// It returns nil in every other case, including a non-device session,
// so the caller falls through to its normal check.
func refuseIfBeyondDeviceCeiling(c fiber.Ctx, perms ...Permission) error {
	if len(perms) == 0 || !IsDeviceSession(c.Context()) {
		return nil
	}
	for _, p := range perms {
		if PermittedForDeviceSession(p) {
			return nil
		}
	}
	auditDeviceCeilingRefusal(c.Context(), perms)
	return fiber.NewError(fiber.StatusForbidden,
		"this permission is not available to a device session")
}

// auditDeviceCeilingRefusal records the attempt. An assistant probing
// the boundary shows up as a run of these rows against one session.
func auditDeviceCeilingRefusal(ctx context.Context, perms []Permission) {
	session := middleware.SessionFromContext(ctx)
	if session == nil {
		return
	}
	attempted := make([]string, 0, len(perms))
	for _, p := range perms {
		attempted = append(attempted, string(p))
	}
	sort.Strings(attempted)

	if deviceCeilingAuditor == nil {
		slog.WarnContext(ctx, "auth: device ceiling refusal not audited (no appender wired)",
			"session_id", session.ID.String(), "attempted", attempted)
		return
	}
	// The attempted permission is the point of the row, so a single
	// permission goes in the scalar key the audit UI already renders
	// and a multi-permission guard falls back to the list key.
	meta := map[string]any{
		"kind":            string(storage.SessionKindDevice),
		"refusal_reason":  "beyond_device_ceiling",
		"session_id":      session.ID.String(),
		"requested_scope": attempted,
	}
	if len(attempted) == 1 {
		meta["actor_permission_attempted"] = attempted[0]
	}
	if err := deviceCeilingAuditor.Append(ctx, &storage.AuditEvent{
		Actor:         AuditActor(ctx),
		Action:        "auth.device.ceiling.refused",
		Resource:      "session:" + session.ID.String(),
		Status:        storage.AuditStatusDenied,
		CorrelationID: session.ID,
		Metadata:      meta,
	}); err != nil {
		// The refusal already happened; losing its audit row must not
		// turn a correct 403 into a 500.
		slog.WarnContext(ctx, "auth: could not audit device ceiling refusal",
			"session_id", session.ID.String(), "error", err.Error())
	}
}
