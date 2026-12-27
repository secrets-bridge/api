// OIDC client (architect Slice B). Single-IdP Authorization Code +
// PKCE flow:
//
//   /auth/oidc/start         redirect to IdP's authorize endpoint
//   /auth/oidc/callback      exchange + verify + JIT-create + issue session
//   /auth/oidc/logout        revoke local session + redirect to IdP end_session
//   /auth/oidc/backchannel   accept logout_token from IdP (RFC 8417)
//
// State storage is Redis-backed: each /start call writes
// {verifier, nonce, return_to} keyed by a 32-byte random state value,
// 5-min TTL. Callback enforces single-use by deleting the key on hit.
//
// JIT provisioning (architect Q5): if the local_users row keyed on the
// IdP-supplied `sub` doesn't exist, create it. Email + display_name
// come from the ID token's `email` + `name` claims. Group-claim →
// role mapping is Slice E's concern; this slice creates the user with
// NO role grants — admin still has to assign a role from the UI
// before the new user can do anything.
//
// MFA enforcement (architect Q6) is gated in Slice D; this slice
// records `amr` from the ID token on the session row for that future
// gate to consult.

package services

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/oauth2"

	"github.com/secrets-bridge/api/pkg/runtime"
	"github.com/secrets-bridge/api/pkg/storage"
)

// OIDCConfig carries the static knobs. Constructed by cmd/api from
// SB_OIDC_* env vars.
type OIDCConfig struct {
	Issuer        string
	ClientID      string
	ClientSecret  string
	RedirectURL   string
	Scopes        []string
	PostLogoutURL string
	// StateTTL bounds how long an in-flight /start → /callback round
	// trip can take. 5 minutes covers IdP redirect + user interaction
	// + MFA challenge without leaving stale state in Redis.
	StateTTL time.Duration

	// AllowUnverifiedEmailNewAccounts lets a sign-in with no
	// `email_verified` claim CREATE an account, bound to
	// (issuer, subject). It never lets one reach an existing account.
	//
	// It exists for Microsoft Entra ID, which does not normally emit
	// `email_verified`: without an identity row there is nothing but the
	// email to go on, and the M2 gate fails closed. Turn it on only for
	// a trusted single-tenant issuer, where every subject the IdP sends
	// is someone the operator already governs.
	//
	// Default false. Once an account has an identity row this setting is
	// irrelevant to it, so it only ever affects a first sign-in.
	AllowUnverifiedEmailNewAccounts bool

	// GroupClaim is the ID-token claim that carries the user's
	// groups (architect Q5, Slice E). Default `groups`. When empty,
	// group-mapping is disabled and JIT-provisioned users carry no
	// role grants.
	GroupClaim string

	// GroupMap maps an IdP group name to a Secrets Bridge role
	// name. Example: `{"sb-admins":"admin","sb-approvers":"approver"}`.
	// On every OIDC sign-in the reconciler:
	//   - ADDS a role grant when the user has the group but no
	//     matching grant (carries `granted_by = "system:oidc"`).
	//   - REMOVES a role grant when the user no longer has the
	//     group BUT the row carries `granted_by = "system:oidc"`.
	// Admin-assigned grants (`granted_by != "system:oidc"`) are
	// left alone — the reconciler ONLY touches OIDC-provisioned
	// rows. This protects break-glass admin assignments + the
	// SB_BOOTSTRAP_ADMIN flow.
	GroupMap map[string]string

	// TrustAMRForMFA — when true, the callback stamps `last_mfa_at`
	// based on the ID token's `amr` claim (RFC 8176 strong factors).
	// Slice D's behaviour.
	//
	// **Default false (post-Slice H4).** The architect pivot
	// (2026-05-31) moved MFA enforcement into the Control Plane
	// itself: /auth/mfa/{challenge,verify} is the ONLY path that
	// stamps `last_mfa_at`. Operators with an IdP that genuinely
	// owns MFA (Entra / Okta with enforced policy) flip this back
	// to true via `SB_OIDC_TRUSTED_AMR_MFA=true` to keep the Slice D
	// behaviour during a transition window.
	//
	// `amr` is still recorded in the `auth.oidc.callback` audit
	// metadata either way — informational for forensic triage.
	TrustAMRForMFA bool
}

// DefaultStateTTL is what cmd/api wires when SB_OIDC_STATE_TTL isn't
// overridden.
const DefaultStateTTL = 5 * time.Minute

// ErrOIDC is the public failure surface — every failure mode returns
// a wrapper around this so handlers can map cleanly.
var ErrOIDC = errors.New("services: oidc")

// OIDCService coordinates provider discovery + OAuth2 client + the
// SessionService.
type OIDCService struct {
	provider *oidc.Provider
	verifier *oidc.IDTokenVerifier
	oauth    *oauth2.Config
	cfg      OIDCConfig
	users    storage.LocalUserRepository
	sessions *SessionService
	audit    storage.AuditEventRepository
	rdb      *runtime.Client

	// Slice E plumbing (group-claim → role mapping). Nil when
	// GroupClaim is empty; the reconciler short-circuits.
	reconciler *RoleReconciler

	// identities binds accounts by (issuer, subject) instead of by
	// email (api#268). Nil keeps the pre-#268 email-only behaviour, so
	// an install that has not wired it is unchanged rather than broken.
	identities UserIdentityRepository
}

// UserIdentityRepository is the slice of storage.UserIdentities this
// service needs. Declared here so a test can substitute a fake without
// a live Postgres.
type UserIdentityRepository interface {
	GetBySubject(ctx context.Context, issuer, subject string) (*storage.UserIdentity, error)
	Link(ctx context.Context, id *storage.UserIdentity) error
}

// WithUserIdentities wires the (issuer, subject) binding. cmd/api calls
// it once the repository exists; returns the receiver so the wiring
// stays a one-liner.
func (s *OIDCService) WithUserIdentities(r UserIdentityRepository) *OIDCService {
	s.identities = r
	return s
}

// bindIdentityIfSelfCreated writes the user_identities row for an
// account this provider just created, so the next sign-in resolves by
// (issuer, subject) and never consults the email claim.
//
// It is deliberately quiet about failure: the user has authenticated and
// the account exists, so refusing the session over a binding we can
// retry on the next sign-in would be the wrong trade. The audit row
// records which way it went.
func (s *OIDCService) bindIdentityIfSelfCreated(ctx context.Context, u *storage.LocalUser, issuer, subject, email string) {
	if s.identities == nil || u == nil {
		return
	}
	err := s.identities.Link(ctx, &storage.UserIdentity{
		UserID:       u.ID,
		ProviderType: "oidc",
		Issuer:       issuer,
		Subject:      subject,
		EmailAtLink:  strings.ToLower(strings.TrimSpace(email)),
		// The account was created by this sign-in, so the identity is
		// the only way into it.
		CreatedAccount: true,
	})
	status := storage.AuditStatusSuccess
	meta := map[string]any{"iss": issuer, "sub": subject, "source": "jit_provision"}
	if err != nil {
		status = storage.AuditStatusFailure
		meta["error"] = err.Error()
	}
	_ = s.audit.Append(ctx, &storage.AuditEvent{
		Actor:    "system:oidc",
		Action:   "user.identity_link",
		Resource: "user:" + u.ID.String(),
		Status:   status,
		Metadata: meta,
	})
}

// WithRoleReconciler attaches the repositories the group-claim
// reconciler needs. cmd/api wires it once the role + user_role
// repos exist. Returns the receiver so wiring stays a one-liner.
func (s *OIDCService) WithRoleReconciler(roles storage.RoleRepository, userRoles storage.UserRoleRepository) *OIDCService {
	s.reconciler = NewRoleReconcilerForTest(s.cfg.GroupClaim, s.cfg.GroupMap, roles, userRoles, s.audit)
	return s
}

// oidcGrantMarker is what the reconciler writes into `granted_by`
// so future re-runs know which rows it owns vs admin-assigned ones.
const oidcGrantMarker = "system:oidc"

// NewOIDCService bootstraps the provider via discovery and wires the
// stored deps. Discovery is a network call — pass a `ctx` with a
// bounded timeout (cmd/api uses the boot context).
func NewOIDCService(
	ctx context.Context,
	cfg OIDCConfig,
	users storage.LocalUserRepository,
	sessions *SessionService,
	audit storage.AuditEventRepository,
	rdb *runtime.Client,
) (*OIDCService, error) {
	if cfg.Issuer == "" || cfg.ClientID == "" || cfg.RedirectURL == "" {
		return nil, fmt.Errorf("%w: issuer + client_id + redirect_url required", ErrOIDC)
	}
	if cfg.StateTTL <= 0 {
		cfg.StateTTL = DefaultStateTTL
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{oidc.ScopeOpenID, "profile", "email"}
	}
	provider, err := oidc.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("%w: discovery: %v", ErrOIDC, err)
	}
	verifier := provider.Verifier(&oidc.Config{ClientID: cfg.ClientID})
	oauth := &oauth2.Config{
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  cfg.RedirectURL,
		Scopes:       cfg.Scopes,
	}
	return &OIDCService{
		provider: provider,
		verifier: verifier,
		oauth:    oauth,
		cfg:      cfg,
		users:    users,
		sessions: sessions,
		audit:    audit,
		rdb:      rdb,
	}, nil
}

// PostLogoutURL exposes the configured RP-initiated logout target so
// the handler can build the end_session URL without re-reading config.
func (s *OIDCService) PostLogoutURL() string { return s.cfg.PostLogoutURL }

// StateTTL is how long an in-flight /start -> /callback round trip
// may take. The handler uses it as the state cookie's Max-Age.
func (s *OIDCService) StateTTL() time.Duration { return s.cfg.StateTTL }

// StateCookiePath scopes the browser-binding state cookie to the
// public callback path from SB_OIDC_REDIRECT_URL (the only request
// that needs it). Falls back to "/" when the path is unusable as a
// cookie path.
func (s *OIDCService) StateCookiePath() string { return oidcStateCookiePath(s.cfg.RedirectURL) }

func oidcStateCookiePath(redirectURL string) string {
	u, err := url.Parse(redirectURL)
	if err != nil {
		return "/"
	}
	p := u.EscapedPath()
	if p == "" || p[0] != '/' || strings.ContainsAny(p, "; ") {
		return "/"
	}
	return p
}

// maxReturnToLen caps the post-login path we persist in Redis and
// echo into a Location header.
const maxReturnToLen = 2048

// SafeReturnTo returns raw when it is a same-origin relative path and
// "/" otherwise (API-S-12 / API-N-08). Accepted: a single leading "/"
// followed by anything except a second "/" or "\". Rejected: absolute
// and scheme URLs, protocol-relative "//host", "/\host", any
// backslash, control characters (browsers strip tab/CR/LF, which
// would turn "/\t/host" into "//host"), invalid UTF-8 and values
// longer than maxReturnToLen. Query strings and fragments are kept so
// the SPA's pathname+search+hash round-trips.
func SafeReturnTo(raw string) string {
	if raw == "" || len(raw) > maxReturnToLen || raw[0] != '/' {
		return "/"
	}
	if len(raw) > 1 && (raw[1] == '/' || raw[1] == '\\') {
		return "/"
	}
	if !utf8.ValidString(raw) {
		return "/"
	}
	for _, r := range raw {
		if r == '\\' || unicode.IsControl(r) {
			return "/"
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || u.Opaque != "" {
		return "/"
	}
	return raw
}

// --- Authorize ------------------------------------------------------

// AuthorizeStart represents one /auth/oidc/start invocation: the
// browser-facing redirect URL and the state token (which the caller
// also stores in a short-lived cookie or as the `state` query param —
// the value comes back in the callback for cross-verification).
type AuthorizeStart struct {
	RedirectURL string
	State       string
}

// authorizeState is what we persist in Redis under the state key. The
// callback round-trips it back out by reading the inbound `state`
// param.
type authorizeState struct {
	Verifier string `json:"v"`
	Nonce    string `json:"n"`
	ReturnTo string `json:"r"`
}

// StepUpOptions toggles the optional `prompt` / `max_age` /
// `acr_values` params on the authorize URL. When zero-valued, the
// regular sign-in flow is used. Slice D wires the step-up modal:
// `{Prompt: "login", MaxAge: 0, ACRValues: "mfa"}` forces the IdP
// to re-prompt for a strong second factor.
type StepUpOptions struct {
	Prompt    string // e.g. "login"
	MaxAgeSet bool   // separate from MaxAge so 0 can be explicit
	MaxAge    int    // seconds; 0 means "no session reuse"
	ACRValues string // e.g. "mfa"
}

// StartAuthorize generates fresh PKCE + nonce + state, persists them
// in Redis (single-use, 5-min TTL), and returns the IdP authorize URL
// the caller should redirect the browser to. `returnTo` is the
// post-login destination on the api's host — the callback redirects
// there after the session cookie is set. It is normalised with
// SafeReturnTo before it is stored.
//
// The caller MUST bind AuthorizeStart.State to the browser (the
// handler sets an HttpOnly cookie) and pass that value back to
// HandleCallback, which refuses a callback whose browser binding is
// missing or different (login CSRF).
func (s *OIDCService) StartAuthorize(ctx context.Context, returnTo string) (*AuthorizeStart, error) {
	return s.StartAuthorizeWith(ctx, returnTo, StepUpOptions{})
}

// StartAuthorizeWith is the step-up-aware variant. The SPA's step-up
// path calls this with `{Prompt: "login", MaxAgeSet: true, MaxAge: 0,
// ACRValues: "mfa"}` so the IdP re-prompts for MFA even when a SSO
// session is already alive.
func (s *OIDCService) StartAuthorizeWith(ctx context.Context, returnTo string, stepUp StepUpOptions) (*AuthorizeStart, error) {
	state, err := randomURLToken(32)
	if err != nil {
		return nil, fmt.Errorf("%w: state mint: %v", ErrOIDC, err)
	}
	verifier, err := randomURLToken(48)
	if err != nil {
		return nil, fmt.Errorf("%w: verifier mint: %v", ErrOIDC, err)
	}
	nonce, err := randomURLToken(16)
	if err != nil {
		return nil, fmt.Errorf("%w: nonce mint: %v", ErrOIDC, err)
	}

	payload, err := json.Marshal(authorizeState{
		Verifier: verifier,
		Nonce:    nonce,
		ReturnTo: SafeReturnTo(returnTo),
	})
	if err != nil {
		return nil, fmt.Errorf("%w: marshal state: %v", ErrOIDC, err)
	}
	if err := s.persistState(ctx, state, payload); err != nil {
		return nil, fmt.Errorf("%w: persist state: %v", ErrOIDC, err)
	}

	challenge := pkceS256(verifier)
	opts := []oauth2.AuthCodeOption{
		oauth2.SetAuthURLParam("code_challenge", challenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
		oidc.Nonce(nonce),
	}
	if stepUp.Prompt != "" {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", stepUp.Prompt))
	}
	if stepUp.MaxAgeSet {
		opts = append(opts, oauth2.SetAuthURLParam("max_age", fmt.Sprintf("%d", stepUp.MaxAge)))
	}
	if stepUp.ACRValues != "" {
		opts = append(opts, oauth2.SetAuthURLParam("acr_values", stepUp.ACRValues))
	}
	authURL := s.oauth.AuthCodeURL(state, opts...)
	return &AuthorizeStart{RedirectURL: authURL, State: state}, nil
}

// --- Callback -------------------------------------------------------

// CallbackResult is what the handler hands back to the HTTP layer —
// the authenticated user's session (cookie value etc.) plus the
// caller-supplied `return_to` so the browser ends up on the SPA page
// the user originally requested.
type CallbackResult struct {
	Issued   *IssuedSession
	ReturnTo string
	User     *storage.LocalUser
}

// HandleCallback completes the Authorization Code + PKCE exchange,
// verifies the ID token (including nonce), JIT-creates the local_users
// row if needed, and issues a server-side session via SessionService.
//
// `state` and `code` come from the IdP's redirect query params.
// `boundState` is the state value the browser carried in the
// HttpOnly cookie set by /start; it must equal `state`, otherwise the
// callback was not started by this browser (login CSRF) and is
// refused before the stored state is consumed. `ip` + `userAgent` are
// stamped on the session row for the audit shape.
func (s *OIDCService) HandleCallback(ctx context.Context, state, boundState, code, ip, userAgent string) (*CallbackResult, error) {
	if state == "" || code == "" {
		return nil, fmt.Errorf("%w: state + code required", ErrOIDC)
	}
	if boundState == "" {
		s.auditFailure(ctx, "state_cookie_missing", nil)
		return nil, fmt.Errorf("%w: state not bound to this browser", ErrOIDC)
	}
	if subtle.ConstantTimeCompare([]byte(boundState), []byte(state)) != 1 {
		s.auditFailure(ctx, "state_cookie_mismatch", nil)
		return nil, fmt.Errorf("%w: state not bound to this browser", ErrOIDC)
	}
	raw, err := s.consumeState(ctx, state)
	if err != nil {
		return nil, fmt.Errorf("%w: state invalid or expired", ErrOIDC)
	}
	var stored authorizeState
	if err := json.Unmarshal(raw, &stored); err != nil {
		return nil, fmt.Errorf("%w: decode stored state: %v", ErrOIDC, err)
	}

	tok, err := s.oauth.Exchange(ctx, code,
		oauth2.SetAuthURLParam("code_verifier", stored.Verifier),
	)
	if err != nil {
		s.auditFailure(ctx, "code_exchange_failed", err)
		return nil, fmt.Errorf("%w: code exchange: %v", ErrOIDC, err)
	}
	rawIDToken, ok := tok.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		s.auditFailure(ctx, "missing_id_token", nil)
		return nil, fmt.Errorf("%w: missing id_token in exchange response", ErrOIDC)
	}
	idToken, err := s.verifier.Verify(ctx, rawIDToken)
	if err != nil {
		s.auditFailure(ctx, "id_token_invalid", err)
		return nil, fmt.Errorf("%w: id_token verify: %v", ErrOIDC, err)
	}
	if idToken.Nonce != stored.Nonce {
		s.auditFailure(ctx, "nonce_mismatch", nil)
		return nil, fmt.Errorf("%w: nonce mismatch", ErrOIDC)
	}

	// `groups` is decoded as a generic []string by default. When
	// `cfg.GroupClaim` overrides the claim name (e.g. `roles`), we
	// re-decode that single key out of the raw map below — `oidc.Claims`
	// always returns the whole token so this stays one round-trip.
	var claims struct {
		Sub           string   `json:"sub"`
		Email         string   `json:"email"`
		EmailVerified any      `json:"email_verified"`
		Name          string   `json:"name"`
		AMR           []string `json:"amr"`
		ACR           string   `json:"acr"`
		Iss           string   `json:"iss"`
		// No Groups field: a typed slice cannot carry the absent /
		// empty / overage distinction that readGroupClaim exists to
		// preserve (#369), and having one invited a second code path
		// that skipped the check for the default claim name.
	}
	if err := idToken.Claims(&claims); err != nil {
		s.auditFailure(ctx, "claims_decode", err)
		return nil, fmt.Errorf("%w: decode claims: %v", ErrOIDC, err)
	}
	if claims.Sub == "" {
		s.auditFailure(ctx, "missing_sub", nil)
		return nil, fmt.Errorf("%w: id_token missing sub claim", ErrOIDC)
	}

	// Identity first (api#268). Once an account has a user_identities row
	// for this issuer, (iss, sub) IS the account, and the email claim is
	// not consulted at all: not to match, and not to verify.
	//
	// That ordering is what makes Microsoft Entra ID usable. Entra does
	// not normally emit `email_verified`, and the M2 gate below fails
	// closed without it, so every Entra user was refused with
	// `email_unverified`. The gate is right for a path that matches
	// accounts by email; the fix is to stop matching by email, not to
	// weaken it.
	var user *storage.LocalUser
	if s.identities != nil {
		id, err := s.identities.GetBySubject(ctx, claims.Iss, claims.Sub)
		switch {
		case err == nil:
			u, uerr := s.users.Get(ctx, id.UserID)
			if uerr != nil {
				s.auditCallbackDenied(ctx, "account_missing", "", map[string]any{
					"sub": claims.Sub, "iss": claims.Iss,
				})
				return nil, fmt.Errorf("%w: identity has no account", ErrOIDC)
			}
			user = u
		case errors.Is(err, storage.ErrNotFound):
			// Fall through to the email path below.
		default:
			return nil, fmt.Errorf("%w: identity lookup: %v", ErrOIDC, err)
		}
	}

	if user == nil {
		// M2 (api#191): without an identity row, local_users rows are
		// matched (and JIT-created) by email, so the email must be one
		// the IdP verified. Without this a different `sub` with an
		// unverified email equal to an existing user's address signs in
		// AS that user.
		//
		// An unverified email may therefore never reach an EXISTING
		// account. It may create a new one, bound to (iss, sub) so the
		// email is never load-bearing again, but only when an operator
		// has opted in for a trusted single-tenant issuer.
		verified := emailVerifiedClaim(claims.EmailVerified)
		hasEmail := strings.TrimSpace(claims.Email) != ""
		switch {
		case !hasEmail:
			s.auditCallbackDenied(ctx, "email_missing", "", map[string]any{
				"sub": claims.Sub, "iss": claims.Iss,
			})
			return nil, fmt.Errorf("%w: id_token carries no email", ErrOIDC)
		case !verified && !s.cfg.AllowUnverifiedEmailNewAccounts:
			s.auditCallbackDenied(ctx, "email_unverified", "", map[string]any{
				"sub": claims.Sub, "iss": claims.Iss, "email": claims.Email,
			})
			// The guidance goes in the error, which reaches the operator,
			// rather than the audit row, which the allowlist keeps to
			// structured values.
			return nil, fmt.Errorf("%w: no identity for this issuer and the email is not verified; "+
				"set SB_OIDC_ALLOW_UNVERIFIED_EMAIL_NEW_ACCOUNTS=true for a trusted single-tenant "+
				"issuer that does not emit email_verified", ErrOIDC)
		case !verified:
			// Opted in: a new account only. Never an existing one.
			if _, err := s.users.GetByEmail(ctx, strings.ToLower(strings.TrimSpace(claims.Email))); err == nil {
				s.auditCallbackDenied(ctx, "email_has_account", "", map[string]any{
					"sub": claims.Sub, "iss": claims.Iss,
				})
				return nil, fmt.Errorf("%w: the email already has an account and the claim is "+
					"unverified, so it cannot be matched; the owner links this issuer from "+
					"their account page", ErrOIDC)
			} else if !errors.Is(err, storage.ErrNotFound) {
				return nil, fmt.Errorf("%w: email lookup: %v", ErrOIDC, err)
			}
		}

		u, err := s.upsertLocalUser(ctx, claims.Sub, claims.Email, claims.Name)
		if err != nil {
			return nil, fmt.Errorf("%w: jit provision: %v", ErrOIDC, err)
		}
		user = u
		// Bind the identity so this account never depends on the email
		// claim again. Only for an account this provider created: a
		// pre-existing password or console-SSO account matched by email
		// is linked through the account page with a fresh second
		// factor, never silently here (review point from api#268).
		s.bindIdentityIfSelfCreated(ctx, user, claims.Iss, claims.Sub, claims.Email)
	}

	// API-S-05: a disabled account must not get a session through SSO
	// either (the password path already refuses it). Checked before the
	// group reconciler so a disabled user's grants are not touched.
	if user.Disabled {
		s.auditCallbackDenied(ctx, "user_disabled", "user:"+user.ID.String(), map[string]any{
			"sub": claims.Sub,
			"iss": claims.Iss,
		})
		return nil, fmt.Errorf("%w: user disabled", ErrOIDC)
	}

	// Slice E — reconcile OIDC-provisioned role grants against the
	// configured GroupMap. Reads the configured claim out of the
	// raw token so `SB_OIDC_GROUP_CLAIM=roles` (or similar) works
	// without changing the typed struct.
	// Read the configured claim out of the raw token for every claim
	// name, including the default `groups`. The typed claims.Groups
	// field cannot carry the absent / empty / overage distinction, and
	// taking a different path for the default name meant the most common
	// configuration was the one that skipped the check (#369).
	rawClaims := map[string]any{}
	if err := idToken.Claims(&rawClaims); err != nil {
		s.auditFailure(ctx, "claims_decode", err)
		return nil, fmt.Errorf("%w: decode raw claims: %v", ErrOIDC, err)
	}
	gc := readGroupClaim(rawClaims, s.cfg.GroupClaim)
	groups := gc.Groups

	switch {
	case gc.Overage:
		// The IdP dropped the claim because it was too large, so this
		// token says nothing about the user's groups. Reconciling would
		// read that silence as "no groups" and REVOKE every grant
		// carrying granted_by=system:oidc, taking access away from
		// someone for joining one group too many.
		//
		// Skipping leaves existing grants alone, which matches what the
		// adjacent reconcile_failed path already does: the user
		// authenticated, we just could not sync grants. Login is not
		// failed, and the audit row names the cause.
		_ = s.audit.Append(ctx, &storage.AuditEvent{
			Actor:    "system:oidc",
			Action:   "auth.oidc.reconcile_skipped",
			Resource: "user:" + user.ID.String(),
			Status:   storage.AuditStatusFailure,
			// `reason` is the machine-readable code. The explanation
			// belongs in the log and the operator docs, not in every
			// audit row: the metadata allowlist rejects free prose and
			// is right to (api#275).
			Metadata: map[string]any{
				"reason":      "group_claim_overage",
				"group_claim": s.cfg.GroupClaim,
			},
		})
	case user.PendingApproval:
		// api#266: an account waiting for approval gets a session that
		// can only read /users/me and sign out
		// (middleware.RequireApprovedExcept), and no grants from the
		// IdP's groups: the role it gets is the approving admin's
		// choice. Its existing grants are left alone.
		_ = s.audit.Append(ctx, &storage.AuditEvent{
			Actor:    "system:oidc",
			Action:   "auth.oidc.reconcile_skipped",
			Resource: "user:" + user.ID.String(),
			Status:   storage.AuditStatusSuccess,
			Metadata: map[string]any{"reason": "pending_approval"},
		})
	case s.reconciler != nil:
		if err := s.reconciler.Reconcile(ctx, user.ID.String(), groups); err != nil {
			// Don't fail the login — the user authenticated; we just
			// couldn't sync grants. Audit and continue.
			_ = s.audit.Append(ctx, &storage.AuditEvent{
				Actor:    "system:oidc",
				Action:   "auth.oidc.reconcile_failed",
				Resource: "user:" + user.ID.String(),
				Status:   storage.AuditStatusFailure,
				Metadata: map[string]any{"error": err.Error(), "groups": groups},
			})
		}
	}

	issued, err := s.sessions.Issue(ctx, user.ID, ip, userAgent)
	if err != nil {
		return nil, fmt.Errorf("%w: session issue: %v", ErrOIDC, err)
	}

	// Slice D — step-up gate input. Stamp `last_mfa_at` when the IdP
	// asserted a strong factor in the `amr` claim. Failure of the
	// stamp is audited but doesn't fail the login; the user just
	// won't pass Tier 2 gates until they re-auth.
	//
	// **Default OFF (Slice H4 architectural pivot).** The Control
	// Plane now owns MFA via /auth/mfa/{challenge,verify}. The OIDC
	// callback only stamps `last_mfa_at` when the operator
	// deliberately opted back in to the IdP-trust model
	// (`SB_OIDC_TRUSTED_AMR_MFA=true`). `amr` stays in the audit
	// metadata regardless — forensic visibility doesn't depend on
	// the trust knob.
	if s.cfg.TrustAMRForMFA && isStrongAMR(claims.AMR) {
		if mfaErr := s.sessions.MarkMFA(ctx, issued.Session.ID, time.Now().UTC()); mfaErr != nil {
			_ = s.audit.Append(ctx, &storage.AuditEvent{
				Actor:    "user:" + user.ID.String(),
				Action:   "session.mfa_stamp_failed",
				Resource: "session:" + issued.Session.ID.String(),
				Status:   storage.AuditStatusFailure,
				Metadata: map[string]any{"error": mfaErr.Error(), "amr": claims.AMR},
			})
		}
	}

	_ = s.audit.Append(ctx, &storage.AuditEvent{
		Actor:    "user:" + user.ID.String(),
		Action:   "auth.oidc.callback",
		Resource: "user:" + user.ID.String(),
		Status:   storage.AuditStatusSuccess,
		Metadata: map[string]any{
			"sub":        claims.Sub,
			"iss":        claims.Iss,
			"acr":        claims.ACR,
			"amr":        claims.AMR,
			"groups":     groups,
			"session_id": issued.Session.ID.String(),
			"ip":         ip,
			"user_agent": userAgent,
		},
	})

	// Re-check on the way out: a state written before return_to was
	// validated at /start may still be live in Redis.
	return &CallbackResult{Issued: issued, ReturnTo: SafeReturnTo(stored.ReturnTo), User: user}, nil
}

// emailVerifiedClaim reports whether the ID token's `email_verified`
// claim is true. Accepts a JSON boolean, or the string "true" that
// some IdPs emit; anything else (absent, false, other strings) is
// not verified.
func emailVerifiedClaim(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return strings.EqualFold(strings.TrimSpace(x), "true")
	default:
		return false
	}
}

// --- Logout ---------------------------------------------------------

// BuildEndSessionURL composes the IdP's RP-initiated logout URL with
// the `post_logout_redirect_uri` param. Returns empty string when the
// provider didn't advertise an `end_session_endpoint` (in which case
// the caller skips the redirect and just clears the cookie).
func (s *OIDCService) BuildEndSessionURL(idTokenHint string) string {
	var meta struct {
		EndSession string `json:"end_session_endpoint"`
	}
	if err := s.provider.Claims(&meta); err != nil || meta.EndSession == "" {
		return ""
	}
	u, err := url.Parse(meta.EndSession)
	if err != nil {
		return ""
	}
	q := u.Query()
	if s.cfg.PostLogoutURL != "" {
		q.Set("post_logout_redirect_uri", s.cfg.PostLogoutURL)
	}
	q.Set("client_id", s.cfg.ClientID)
	if idTokenHint != "" {
		q.Set("id_token_hint", idTokenHint)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// HandleBackchannelLogout consumes a logout_token POSTed by the IdP
// (RFC 8417). Verifies signature + issuer + audience + the events
// claim, then revokes every server-side session bound to the user's
// `sub`. Idempotent — the IdP can retry safely.
func (s *OIDCService) HandleBackchannelLogout(ctx context.Context, logoutTokenRaw string) error {
	if logoutTokenRaw == "" {
		return fmt.Errorf("%w: empty logout_token", ErrOIDC)
	}
	tok, err := s.verifier.Verify(ctx, logoutTokenRaw)
	if err != nil {
		return fmt.Errorf("%w: logout_token verify: %v", ErrOIDC, err)
	}
	var claims struct {
		Sub    string                 `json:"sub"`
		Events map[string]interface{} `json:"events"`
		Iss    string                 `json:"iss"`
	}
	if err := tok.Claims(&claims); err != nil {
		return fmt.Errorf("%w: decode logout claims: %v", ErrOIDC, err)
	}
	if claims.Sub == "" {
		return fmt.Errorf("%w: logout_token missing sub", ErrOIDC)
	}
	if _, ok := claims.Events["http://schemas.openid.net/event/backchannel-logout"]; !ok {
		return fmt.Errorf("%w: logout_token missing backchannel-logout event", ErrOIDC)
	}
	user, err := s.users.GetByEmail(ctx, oidcUserLookup(claims.Sub, ""))
	if err != nil {
		// Sub-as-email isn't always correct (some IdPs use UUIDs).
		// Treat lookup failure as "no local user, nothing to revoke"
		// rather than 500-ing — the IdP retry path doesn't help.
		return nil
	}
	if _, err := s.sessions.RevokeAllForUser(ctx, user.ID); err != nil {
		return fmt.Errorf("%w: revoke sessions: %v", ErrOIDC, err)
	}
	_ = s.audit.Append(ctx, &storage.AuditEvent{
		Actor:    "system:oidc",
		Action:   "auth.oidc.backchannel_logout",
		Resource: "user:" + user.ID.String(),
		Status:   storage.AuditStatusSuccess,
		Metadata: map[string]any{"sub": claims.Sub, "iss": claims.Iss},
	})
	return nil
}

// --- group-claim → role reconciler (Slice E) ------------------------

// RoleReconciler reconciles `user_roles` against a group → role map.
// Lives as its own type (rather than just a method on OIDCService) so
// tests can construct it directly without booting a live OIDC
// provider. OIDCService delegates to a RoleReconciler instance.
type RoleReconciler struct {
	groupClaim string
	groupMap   map[string]string
	roles      storage.RoleRepository
	userRoles  storage.UserRoleRepository
	audit      storage.AuditEventRepository
}

// NewRoleReconcilerForTest exposes the constructor for the
// integration-test harness. Production code path constructs the
// reconciler indirectly via OIDCService.WithRoleReconciler — the
// `ForTest` suffix makes the intent explicit and surfaces in PR
// review when a caller misuses it.
func NewRoleReconcilerForTest(
	groupClaim string,
	groupMap map[string]string,
	roles storage.RoleRepository,
	userRoles storage.UserRoleRepository,
	audit storage.AuditEventRepository,
) *RoleReconciler {
	return &RoleReconciler{
		groupClaim: groupClaim,
		groupMap:   normalizeGroupMap(groupMap),
		roles:      roles,
		userRoles:  userRoles,
		audit:      audit,
	}
}

// normalizeGroupMap lowercases every key in the configured group map so
// `Reconcile` can match incoming IdP group names case-insensitively.
// IdP group names often differ in case from the deployer's expectation
// (`SB-Admins` from one IdP, `sb-admins` in the SB_OIDC_GROUP_MAP);
// silent name mismatch is the most common cause of zero-grant SSO
// users seen in the field (a staging deployment, 2026-06-01). Values are preserved
// verbatim because they map to internal role names (admin / approver /
// developer) that the api creates and so are always lowercase by
// convention. If two configured keys collapse to the same lower-cased
// form (e.g. `sb-admins` AND `SB-Admins`), the last-write wins; the
// boot-time validator should catch this case, but the deterministic
// behaviour is documented here for the rare race.
func normalizeGroupMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return in
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[strings.ToLower(k)] = v
	}
	return out
}

// Reconcile adds + removes OIDC-provisioned grants for `userID` so the
// set matches `groups` filtered through the group map. Idempotent
// across repeated runs with identical inputs. Admin-assigned grants
// (granted_by != "system:oidc") are left untouched.
func (r *RoleReconciler) Reconcile(ctx context.Context, userID string, groups []string) error {
	if r.groupClaim == "" || r.roles == nil || r.userRoles == nil {
		return nil
	}

	// Case-insensitive match: IdPs (Authentik in particular) emit group
	// names in whatever case the operator typed them in the admin UI;
	// the configured map is normalised to lower-case at construction so
	// any case combination resolves to the same role. See
	// `normalizeGroupMap` for the why.
	desired := map[string]struct{}{}
	for _, g := range groups {
		if role, ok := r.groupMap[strings.ToLower(g)]; ok && role != "" {
			desired[role] = struct{}{}
		}
	}

	current, err := r.userRoles.ListByUser(ctx, userID)
	if err != nil {
		return fmt.Errorf("list user_roles: %w", err)
	}

	roleByName := map[string]uuid.UUID{}
	for _, roleName := range r.groupMap {
		if _, seen := roleByName[roleName]; seen {
			continue
		}
		role, err := r.roles.GetByName(ctx, roleName)
		if err == nil {
			roleByName[roleName] = role.ID
		}
	}

	oidcGrants := map[uuid.UUID]*storage.UserRole{}
	for _, g := range current {
		if g.GrantedBy == oidcGrantMarker {
			oidcGrants[g.RoleID] = g
		}
	}

	wantPresent := map[uuid.UUID]string{}
	for roleName := range desired {
		if roleID, ok := roleByName[roleName]; ok {
			wantPresent[roleID] = roleName
		}
	}

	added := []string{}
	for roleID, roleName := range wantPresent {
		if _, ok := oidcGrants[roleID]; ok {
			continue
		}
		grant := &storage.UserRole{
			UserID:    userID,
			RoleID:    roleID,
			Scope:     map[string]any{},
			GrantedBy: oidcGrantMarker,
		}
		if err := r.userRoles.Grant(ctx, grant); err != nil {
			return fmt.Errorf("grant role %q: %w", roleName, err)
		}
		added = append(added, roleName)
	}

	revoked := []string{}
	for roleID, grant := range oidcGrants {
		if _, keep := wantPresent[roleID]; keep {
			continue
		}
		roleName := roleID.String()
		if rr, err := r.roles.Get(ctx, roleID); err == nil {
			roleName = rr.Name
		}
		if err := r.userRoles.Revoke(ctx, grant.ID); err != nil {
			return fmt.Errorf("revoke role %q: %w", roleName, err)
		}
		revoked = append(revoked, roleName)
	}

	if len(added) > 0 || len(revoked) > 0 {
		_ = r.audit.Append(ctx, &storage.AuditEvent{
			Actor:    "system:oidc",
			Action:   "auth.oidc.role_reconcile",
			Resource: "user:" + userID,
			Status:   storage.AuditStatusSuccess,
			Metadata: map[string]any{
				"groups":  groups,
				"added":   added,
				"revoked": revoked,
			},
		})
	} else if len(groups) > 0 && len(desired) == 0 && len(r.groupMap) > 0 {
		// Diagnostic signal — groups arrived in the ID token but NONE
		// matched the configured map. Today this looks identical in the
		// audit log to "user arrived with no groups at all" (no
		// role_reconcile event in either case), so operators triaging
		// zero-permission SSO users had no way to tell them apart.
		// Emit an explicit "we saw groups but couldn't map any" event
		// so the next operator sees the mismatch immediately and can
		// fix SB_OIDC_GROUP_MAP or the IdP group names. Configured map
		// keys included so the diff is obvious in one query.
		mapKeys := make([]string, 0, len(r.groupMap))
		for k := range r.groupMap {
			mapKeys = append(mapKeys, k)
		}
		_ = r.audit.Append(ctx, &storage.AuditEvent{
			Actor:    "system:oidc",
			Action:   "auth.oidc.role_reconcile_zero_match",
			Resource: "user:" + userID,
			Status:   storage.AuditStatusFailure,
			Metadata: map[string]any{
				"groups":              groups,
				"configured_map_keys": mapKeys,
			},
		})
	}
	return nil
}

// groupClaim is what the ID token said about the user's groups.
//
// The three states are distinct on purpose. "The claim was absent" and
// "the claim was an empty list" used to collapse into the same nil
// slice, so the reconciler could not tell a user who genuinely lost
// every mapped group from a token that never carried the claim at all
// (#369). It revoked grants either way.
type groupClaim struct {
	// Groups is the list the token carried. Empty when Present is false.
	Groups []string
	// Present is true when the configured claim appeared in the token,
	// including as an empty list.
	Present bool
	// Overage is true when the IdP signalled that it left the claim out
	// because it was too large to include. Microsoft Entra ID does this
	// past 200 groups in a JWT: it drops `groups` and adds a
	// `_claim_names` entry naming it, with `_claim_sources` pointing at
	// a Graph endpoint that holds the real list.
	//
	// Microsoft's guidance is to test for the presence of `_claim_names`
	// and not to rely on its value, which is what this does.
	Overage bool
}

// readGroupClaim inspects a decoded claim set for the configured claim.
// It works on the raw map rather than a typed field so a deployment can
// point SB_OIDC_GROUP_CLAIM at `roles`, or any other name, without a
// code change.
//
// It takes the map rather than the *oidc.IDToken so it stays a pure
// function of its input: an IDToken cannot be constructed outside the
// library, which would have left this untestable.
func readGroupClaim(raw map[string]any, claimName string) groupClaim {
	if claimName == "" {
		return groupClaim{}
	}

	// Check the overage indicator before the claim itself: when the IdP
	// has signalled an overage the claim is absent *because* it was too
	// large, which is the opposite of "this user has no groups".
	if names, ok := raw["_claim_names"].(map[string]any); ok {
		if _, named := names[claimName]; named {
			return groupClaim{Overage: true}
		}
	}

	v, ok := raw[claimName]
	if !ok {
		return groupClaim{}
	}
	arr, ok := v.([]any)
	if !ok {
		// Present but not a list. Still Present: the IdP sent the claim,
		// it is just not a shape we can read, and treating that as "no
		// groups" is the bug this type exists to avoid.
		return groupClaim{Present: true}
	}
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		if s, ok := x.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return groupClaim{Groups: out, Present: true}
}

// --- helpers --------------------------------------------------------

// oidcUserLookup picks the email when set, falling back to sub. A
// follow-up slice adds an explicit `local_users.oidc_sub` column +
// `GetBySub` lookup; v1 reuses the email column because most IdPs
// emit a stable `email` claim with the `openid email` scope and that
// keeps the schema unchanged.
func oidcUserLookup(sub, email string) string {
	v := strings.TrimSpace(email)
	if v == "" {
		v = strings.TrimSpace(sub)
	}
	return strings.ToLower(v)
}

// upsertLocalUser returns the existing row for the claims or creates
// a fresh one with no role grants. Admin still has to assign a role
// in the UI before the new user can do anything beyond `/users/me`.
func (s *OIDCService) upsertLocalUser(ctx context.Context, sub, email, displayName string) (*storage.LocalUser, error) {
	lookup := oidcUserLookup(sub, email)
	if existing, err := s.users.GetByEmail(ctx, lookup); err == nil {
		return existing, nil
	}
	// Generate a random unguessable password — OIDC users never use it.
	// SetPasswordHash requires a real bcrypt hash; using a random one
	// keeps the local-admin login path strictly disjoint from OIDC.
	randomPW, err := randomURLToken(32)
	if err != nil {
		return nil, err
	}
	// Same cost as the local-admin hashes and the dummy hash: a
	// cheaper hash here would let /auth/login timing tell SSO-created
	// accounts apart from unknown emails.
	hash, err := bcrypt.GenerateFromPassword([]byte(randomPW), passwordBcryptCost)
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(displayName)
	if name == "" {
		name = strings.TrimSpace(email)
	}
	if name == "" {
		name = lookup
	}
	row := &storage.LocalUser{
		Email:        lookup,
		PasswordHash: hash,
		DisplayName:  name,
	}
	if err := s.users.Create(ctx, row); err != nil {
		// If we lose a race with another concurrent OIDC login for the
		// same user, re-read and return the winning row.
		if errors.Is(err, storage.ErrLocalUserExists) {
			existing, lookupErr := s.users.GetByEmail(ctx, lookup)
			if lookupErr == nil {
				return existing, nil
			}
		}
		return nil, err
	}
	_ = s.audit.Append(ctx, &storage.AuditEvent{
		Actor:    "system:oidc",
		Action:   "auth.oidc.jit_provision",
		Resource: "user:" + row.ID.String(),
		Status:   storage.AuditStatusSuccess,
		Metadata: map[string]any{"sub": sub, "email": email},
	})
	return row, nil
}

func (s *OIDCService) persistState(ctx context.Context, state string, payload []byte) error {
	return s.rdb.Raw().Set(ctx, oidcStateKey(s.rdb, state), payload, s.cfg.StateTTL).Err()
}

func (s *OIDCService) consumeState(ctx context.Context, state string) ([]byte, error) {
	key := oidcStateKey(s.rdb, state)
	val, err := s.rdb.Raw().GetDel(ctx, key).Bytes()
	if err != nil {
		return nil, err
	}
	if len(val) == 0 {
		return nil, fmt.Errorf("state empty")
	}
	return val, nil
}

func (s *OIDCService) auditFailure(ctx context.Context, kind string, err error) {
	meta := map[string]any{"error_kind": kind}
	if err != nil {
		meta["error"] = err.Error()
	}
	_ = s.audit.Append(ctx, &storage.AuditEvent{
		Actor:    "anonymous",
		Action:   "auth.oidc.callback",
		Resource: "auth:oidc",
		Status:   storage.AuditStatusDenied,
		Metadata: meta,
	})
}

// auditCallbackDenied records a refused callback that got past token
// verification, with identifying claims (never tokens) for triage.
func (s *OIDCService) auditCallbackDenied(ctx context.Context, kind, resource string, extra map[string]any) {
	if resource == "" {
		resource = "auth:oidc"
	}
	meta := map[string]any{"error_kind": kind}
	for k, v := range extra {
		meta[k] = v
	}
	_ = s.audit.Append(ctx, &storage.AuditEvent{
		Actor:    "anonymous",
		Action:   "auth.oidc.callback",
		Resource: resource,
		Status:   storage.AuditStatusDenied,
		Metadata: meta,
	})
}

func oidcStateKey(rdb *runtime.Client, state string) string {
	return rdb.Key("oidc:state", state)
}

func randomURLToken(byteLen int) (string, error) {
	b := make([]byte, byteLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// isStrongAMR reports whether the `amr` claim asserts a factor
// strong enough to justify stamping last_mfa_at. The OIDC spec
// defines (RFC 8176): mfa, otp, hwk, fido, swk, sc, pop, ftp,
// kba, mca, eye, geo, retina. We treat the multi-factor + hardware
// + biometric subset as "strong"; `pwd` and `kba` alone are not.
//
// Operators wanting a stricter list can override by post-processing
// the token in a custom IdP middleware before this code sees it.
func isStrongAMR(amr []string) bool {
	for _, a := range amr {
		switch a {
		case "mfa", "otp", "hwk", "fido", "swk", "sc", "pop", "eye", "fpt", "retina":
			return true
		}
	}
	return false
}

// Ensure imports referenced indirectly are kept (linter sweep).
var _ = uuid.Nil
