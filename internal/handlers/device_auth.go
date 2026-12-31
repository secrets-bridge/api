package handlers

// HTTP layer for the device authorization grant (api#374, RFC 8628).
//
// Four routes, two of them public by necessity:
//
//	POST /api/v1/auth/device/start   public  — a headless client opens a flow
//	POST /api/v1/auth/device/token   public  — the same client polls for its session
//	GET  /api/v1/auth/device         authed  — the approval page resolves a typed code
//	POST /api/v1/auth/device/decide  authed  — a person approves or refuses
//
// The two public routes carry their own short-lived credential: the
// device code the client was handed at start. The two authed routes sit
// behind the ordinary session gate, so login and MFA already apply to
// the moment a person grants access.

import (
	"errors"
	"strings"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"

	"github.com/secrets-bridge/api/internal/auth"
	"github.com/secrets-bridge/api/internal/services"
	"github.com/secrets-bridge/api/pkg/storage"
)

// DeviceAuth is the HTTP layer over services.DeviceAuthService.
type DeviceAuth struct {
	svc *services.DeviceAuthService
}

// NewDeviceAuth binds the handler to its service.
func NewDeviceAuth(svc *services.DeviceAuthService) *DeviceAuth {
	return &DeviceAuth{svc: svc}
}

// StartRequest is the body of POST /auth/device/start.
type StartRequest struct {
	ClientName string   `json:"client_name"`
	Scope      []string `json:"scope,omitempty"`
}

// StartResponse mirrors RFC 8628 section 3.2. `device_code` and
// `user_code` are returned exactly once and are never retrievable
// again.
type StartResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete,omitempty"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// Start opens a flow. Public: the caller has no credential yet, which
// is the problem this grant exists to solve.
func (h *DeviceAuth) Start(c fiber.Ctx) error {
	var body StartRequest
	if err := c.Bind().JSON(&body); err != nil {
		return fiber.NewError(fiber.StatusBadRequest, "invalid body")
	}
	started, err := h.svc.Start(c.Context(), body.ClientName, body.Scope)
	if err != nil {
		return fiber.NewError(fiber.StatusBadRequest, "device authorization rejected")
	}
	resp := StartResponse{
		DeviceCode:      started.DeviceCode,
		UserCode:        started.UserCode,
		VerificationURI: started.VerificationURI,
		ExpiresIn:       started.ExpiresIn,
		Interval:        started.Interval,
	}
	// RFC 8628 section 3.3.1: the convenience URL that pre-fills the
	// code. Only offered when a base URL is configured.
	if started.VerificationURI != "" {
		resp.VerificationURIComplete = started.VerificationURI +
			"?user_code=" + started.UserCode
	}
	return c.Status(fiber.StatusOK).JSON(resp)
}

// PendingAuthorization is what the approval page renders. It carries
// no code: the page already holds the one the person typed, and
// echoing it back would put it in another log.
type PendingAuthorization struct {
	ClientName     string   `json:"client_name"`
	RequestedScope []string `json:"requested_scope"`
	ExpiresAt      string   `json:"expires_at"`
}

// Lookup resolves a typed user code so the approval page can show what
// is being authorized. Behind the session gate, and rate limited per
// account because a user code is short enough to search.
func (h *DeviceAuth) Lookup(c fiber.Ctx) error {
	actorID, err := h.actor(c)
	if err != nil {
		return err
	}
	code := strings.TrimSpace(c.Query("user_code"))
	if code == "" {
		return fiber.NewError(fiber.StatusBadRequest, "user_code required")
	}
	row, err := h.svc.Lookup(c.Context(), actorID, code)
	if err != nil {
		return deviceLookupErr(err)
	}
	return c.Status(fiber.StatusOK).JSON(PendingAuthorization{
		ClientName:     row.ClientName,
		RequestedScope: row.RequestedScope,
		ExpiresAt:      row.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z07:00"),
	})
}

// DecideRequest is the body of POST /auth/device/decide.
type DecideRequest struct {
	UserCode string `json:"user_code"`
	Approve  bool   `json:"approve"`
}

// Decide records a person's ruling on a typed user code.
func (h *DeviceAuth) Decide(c fiber.Ctx) error {
	actorID, err := h.actor(c)
	if err != nil {
		return err
	}
	var body DecideRequest
	if err := c.Bind().JSON(&body); err != nil {
		return fiber.NewError(fiber.StatusBadRequest, "invalid body")
	}
	if strings.TrimSpace(body.UserCode) == "" {
		return fiber.NewError(fiber.StatusBadRequest, "user_code required")
	}
	if err := h.svc.Decide(c.Context(), body.UserCode, actorID, body.Approve); err != nil {
		return deviceLookupErr(err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

// TokenRequest is the body of POST /auth/device/token.
type TokenRequest struct {
	DeviceCode string `json:"device_code"`
	GrantType  string `json:"grant_type,omitempty"`
}

// TokenResponse carries the session a client may now use. The value is
// returned in the body rather than a Set-Cookie header because the
// holder has no cookie jar; it is the same session row either way, so
// revocation, logout and expiry apply unchanged.
type TokenResponse struct {
	SessionToken string `json:"session_token"`
	TokenType    string `json:"token_type"`
	ExpiresAt    string `json:"expires_at"`
}

// tokenError is the OAuth 2.0 error shape RFC 8628 section 3.5 uses.
type tokenError struct {
	Error string `json:"error"`
}

// Token exchanges an approved device code for a session.
func (h *DeviceAuth) Token(c fiber.Ctx) error {
	var body TokenRequest
	if err := c.Bind().JSON(&body); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(tokenError{Error: "invalid_request"})
	}
	if strings.TrimSpace(body.DeviceCode) == "" {
		return c.Status(fiber.StatusBadRequest).JSON(tokenError{Error: "invalid_request"})
	}
	// RFC 8628 section 3.4 names the grant type. Accept an absent one
	// so a minimal client works, but refuse a wrong one rather than
	// silently treating it as the device grant.
	if body.GrantType != "" && body.GrantType != "urn:ietf:params:oauth:grant-type:device_code" {
		return c.Status(fiber.StatusBadRequest).JSON(tokenError{Error: "unsupported_grant_type"})
	}

	issued, err := h.svc.Poll(c.Context(), body.DeviceCode, c.IP(), c.Get("User-Agent"))
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(tokenError{Error: deviceTokenErrorCode(err)})
	}
	return c.Status(fiber.StatusOK).JSON(TokenResponse{
		SessionToken: issued.CookieValue,
		TokenType:    "session",
		ExpiresAt:    issued.AbsoluteExpiry.UTC().Format("2006-01-02T15:04:05Z07:00"),
	})
}

// actor resolves the authenticated user as a UUID. The identity comes
// from the session only, never from the body or a query string.
func (h *DeviceAuth) actor(c fiber.Ctx) (uuid.UUID, error) {
	raw, ok := auth.IdentityFromContext(c.Context())
	if !ok || raw == "" {
		return uuid.Nil, fiber.NewError(fiber.StatusUnauthorized, "authentication required")
	}
	id, err := uuid.Parse(raw)
	if err != nil {
		return uuid.Nil, fiber.NewError(fiber.StatusUnauthorized, "authentication required")
	}
	return id, nil
}

// deviceTokenErrorCode maps a service sentinel to the RFC 8628 code.
func deviceTokenErrorCode(err error) string {
	switch {
	case errors.Is(err, services.ErrDeviceAuthPending):
		return "authorization_pending"
	case errors.Is(err, services.ErrDeviceAuthSlowDown):
		return "slow_down"
	case errors.Is(err, services.ErrDeviceAuthDenied):
		return "access_denied"
	case errors.Is(err, services.ErrDeviceAuthExpired):
		return "expired_token"
	default:
		return "invalid_grant"
	}
}

// deviceLookupErr maps the approval-side failures. A code that is
// unknown, lapsed or already decided is reported the same way, so the
// page cannot be used to tell live codes from dead ones.
func deviceLookupErr(err error) error {
	switch {
	case errors.Is(err, services.ErrDeviceAuthTooManyAttempts):
		return fiber.NewError(fiber.StatusTooManyRequests, "too many attempts")
	case errors.Is(err, storage.ErrNotFound),
		errors.Is(err, storage.ErrDeviceAuthNotClaimable):
		return fiber.NewError(fiber.StatusNotFound, "no pending authorization for that code")
	default:
		return fiber.NewError(fiber.StatusInternalServerError, "device authorization failed")
	}
}
