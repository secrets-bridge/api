// Device authorization grant (api#374, RFC 8628).
//
// A headless client cannot complete the browser handshake that
// produces `sb_session`, and there is no user-level API token by
// design (api#191). This flow lets such a client end up holding an
// ordinary session: it starts a flow, a person approves it in a
// browser where login and MFA already apply, and the client exchanges
// its device code for a session bound to that person.
//
// Hard rules respected:
//   - Neither code is persisted in plaintext; only SHA-256.
//   - The plaintext codes are returned exactly once, at Start.
//   - Redemption is single-shot. Two concurrent polls cannot both
//     walk away with a session.
//   - Every transition emits an audit event naming the deciding user.

package services

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/secrets-bridge/api/internal/auth"
	"github.com/secrets-bridge/api/pkg/runtime"
	"github.com/secrets-bridge/api/pkg/storage"
)

// RFC 8628 error conditions, surfaced to the handler so it can render
// the spec's error codes without re-deriving them.
var (
	// ErrDeviceAuthPending maps to `authorization_pending`.
	ErrDeviceAuthPending = errors.New("services: device authorization pending")
	// ErrDeviceAuthSlowDown maps to `slow_down`.
	ErrDeviceAuthSlowDown = errors.New("services: device authorization polled too fast")
	// ErrDeviceAuthExpired maps to `expired_token`. Also returned for
	// an unknown or already-redeemed device code, so a caller cannot
	// tell the three apart and probe for live codes.
	ErrDeviceAuthExpired = errors.New("services: device authorization expired")
	// ErrDeviceAuthDenied maps to `access_denied`.
	ErrDeviceAuthDenied = errors.New("services: device authorization denied")
	// ErrDeviceAuthTooManyAttempts is returned when one account has
	// tried too many user codes. The code is short enough to guess at
	// scale, so the approval lookup is the place that needs a limit;
	// the token endpoint does not, because a device code is 32 random
	// bytes and guessing one is not a threat worth rate limiting.
	ErrDeviceAuthTooManyAttempts = errors.New("services: too many device code attempts")
)

// userCodeAlphabet omits vowels, so a generated code cannot spell
// something unfortunate, and omits characters that are misread aloud
// or across fonts (0/O, 1/I/L). 20 symbols over 8 places is about 34
// bits, which is appropriate for a code that lives minutes, is single
// use, and sits behind a rate limit.
const userCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ"

const (
	userCodeLength   = 8
	deviceCodeBytes  = 32
	userCodeGroupSep = "-"
)

// DeviceAuthPolicy tunes the handshake.
type DeviceAuthPolicy struct {
	// CodeTTL is how long a started flow stays usable. RFC 8628
	// `expires_in`.
	CodeTTL time.Duration
	// PollInterval is the minimum gap between polls. RFC 8628
	// `interval`; polling faster earns `slow_down`.
	PollInterval time.Duration
	// VerificationURI is where the person goes to type the user code.
	VerificationURI string
	// LookupLimit and LookupWindow bound how many user codes one
	// account may try. A code is about 34 bits, so without this an
	// authenticated attacker could search the live set.
	LookupLimit  int
	LookupWindow time.Duration
}

// DefaultDeviceAuthPolicy is what cmd/api wires when nothing overrides
// it. Ten minutes is long enough to find a browser and short enough
// that an abandoned flow does not linger.
func DefaultDeviceAuthPolicy() DeviceAuthPolicy {
	return DeviceAuthPolicy{
		CodeTTL:      10 * time.Minute,
		PollInterval: 5 * time.Second,
		LookupLimit:  10,
		LookupWindow: 5 * time.Minute,
	}
}

// DeviceAuthService owns the flow.
type DeviceAuthService struct {
	authz    storage.DeviceAuthorizationRepository
	sessions *SessionService
	audit    storage.AuditEventRepository
	limiter  *runtime.Client
	policy   DeviceAuthPolicy
}

// NewDeviceAuthService binds the dependencies.
func NewDeviceAuthService(
	authz storage.DeviceAuthorizationRepository,
	sessions *SessionService,
	audit storage.AuditEventRepository,
) *DeviceAuthService {
	return &DeviceAuthService{
		authz:    authz,
		sessions: sessions,
		audit:    audit,
		policy:   DefaultDeviceAuthPolicy(),
	}
}

// WithLimiter installs the Redis-backed limiter for the approval
// lookup. Without it the lookup is unlimited, which cmd/api refuses
// outside local development.
func (s *DeviceAuthService) WithLimiter(c *runtime.Client) *DeviceAuthService {
	s.limiter = c
	return s
}

// WithPolicy overrides the defaults, returning the receiver so wiring
// stays a one-liner.
func (s *DeviceAuthService) WithPolicy(p DeviceAuthPolicy) *DeviceAuthService {
	if p.CodeTTL > 0 {
		s.policy.CodeTTL = p.CodeTTL
	}
	if p.PollInterval > 0 {
		s.policy.PollInterval = p.PollInterval
	}
	if p.VerificationURI != "" {
		s.policy.VerificationURI = p.VerificationURI
	}
	if p.LookupLimit > 0 {
		s.policy.LookupLimit = p.LookupLimit
	}
	if p.LookupWindow > 0 {
		s.policy.LookupWindow = p.LookupWindow
	}
	return s
}

// Policy exposes the current settings for the handler's response shape.
func (s *DeviceAuthService) Policy() DeviceAuthPolicy { return s.policy }

// StartedDeviceAuth is returned once, at Start.
type StartedDeviceAuth struct {
	DeviceCode      string
	UserCode        string
	VerificationURI string
	ExpiresIn       int
	Interval        int
}

// Start opens a flow for `clientName`. Both plaintext codes are
// returned here and nowhere else.
func (s *DeviceAuthService) Start(
	ctx context.Context,
	clientName string,
	requestedScope []string,
) (*StartedDeviceAuth, error) {
	clientName = strings.TrimSpace(clientName)
	if clientName == "" {
		return nil, errors.New("services: client name required")
	}
	if len(clientName) > 128 {
		return nil, errors.New("services: client name too long")
	}

	deviceCode, deviceHash, err := newDeviceCode()
	if err != nil {
		return nil, err
	}
	userCode, err := newUserCode()
	if err != nil {
		return nil, err
	}
	userHash := hashUserCode(userCode)

	// api#375: clamp the client's requested scope to the device-session
	// ceiling before it is persisted. A client may ask for less than the
	// ceiling but never more, so what the approval screen shows the
	// person and what this row records are both truthful about the most
	// the session could ever do. The ceiling is enforced again on every
	// request; this is not the boundary, it is the record.
	requestedScope = auth.IntersectWithDeviceCeiling(requestedScope)

	row := &storage.DeviceAuthorization{
		DeviceCodeHash: deviceHash,
		UserCodeHash:   userHash,
		ClientName:     clientName,
		RequestedScope: requestedScope,
		ExpiresAt:      time.Now().UTC().Add(s.policy.CodeTTL),
	}
	if err := s.authz.Create(ctx, row); err != nil {
		return nil, err
	}

	_ = s.audit.Append(ctx, &storage.AuditEvent{
		Actor:         "anonymous",
		Action:        "auth.device.start",
		Resource:      "device_authorization:" + row.ID.String(),
		Status:        storage.AuditStatusSuccess,
		CorrelationID: row.ID,
		Metadata: map[string]any{
			"client_name":     clientName,
			"requested_scope": requestedScope,
			"expires_at":      row.ExpiresAt.Format(time.RFC3339Nano),
		},
	})

	return &StartedDeviceAuth{
		DeviceCode:      deviceCode,
		UserCode:        userCode,
		VerificationURI: s.policy.VerificationURI,
		ExpiresIn:       int(s.policy.CodeTTL.Seconds()),
		Interval:        int(s.policy.PollInterval.Seconds()),
	}, nil
}

// Lookup resolves a typed user code for the approval page. It refuses
// anything that is not still pending, so the page never offers a
// decision that cannot be recorded.
func (s *DeviceAuthService) Lookup(
	ctx context.Context,
	actor uuid.UUID,
	userCode string,
) (*storage.DeviceAuthorization, error) {
	if err := s.chargeLookup(ctx, actor); err != nil {
		return nil, err
	}
	row, err := s.authz.GetByUserCodeHash(ctx, hashUserCode(userCode))
	if err != nil {
		return nil, err
	}
	if row.Expired(time.Now().UTC()) || row.State != storage.DeviceAuthPending {
		return nil, storage.ErrNotFound
	}
	return row, nil
}

// Decide records a person's approval or refusal of a typed user code.
func (s *DeviceAuthService) Decide(
	ctx context.Context,
	userCode string,
	approver uuid.UUID,
	approved bool,
) error {
	if err := s.chargeLookup(ctx, approver); err != nil {
		return err
	}
	row, err := s.authz.GetByUserCodeHash(ctx, hashUserCode(userCode))
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if row.Expired(now) {
		return storage.ErrNotFound
	}
	if err := s.authz.Decide(ctx, row.ID, approver, approved, now); err != nil {
		return err
	}

	action := "auth.device.deny"
	if approved {
		action = "auth.device.approve"
	}
	_ = s.audit.Append(ctx, &storage.AuditEvent{
		Actor:         "user:" + approver.String(),
		Action:        action,
		Resource:      "device_authorization:" + row.ID.String(),
		Status:        storage.AuditStatusSuccess,
		CorrelationID: row.ID,
		Metadata: map[string]any{
			"client_name":     row.ClientName,
			"requested_scope": row.RequestedScope,
			"user_id":         approver.String(),
		},
	})
	return nil
}

// chargeLookup spends one attempt from the actor's budget. A miss is
// audited so a search shows up in the trail rather than only as a 429.
func (s *DeviceAuthService) chargeLookup(ctx context.Context, actor uuid.UUID) error {
	if s.limiter == nil {
		return nil
	}
	res, err := s.limiter.AllowN(
		ctx, "device_code_lookup:"+actor.String(), s.policy.LookupLimit, s.policy.LookupWindow,
	)
	if err != nil {
		// Fail closed: an unreachable limiter must not turn into an
		// unlimited search over a 34-bit code space.
		return ErrDeviceAuthTooManyAttempts
	}
	if !res.Ok {
		_ = s.audit.Append(ctx, &storage.AuditEvent{
			Actor:    "user:" + actor.String(),
			Action:   "auth.device.lookup_throttled",
			Resource: "device_authorization:none",
			Status:   storage.AuditStatusFailure,
			Metadata: map[string]any{"user_id": actor.String()},
		})
		return ErrDeviceAuthTooManyAttempts
	}
	return nil
}

// Poll exchanges a device code for a session once a person has
// approved it. The RFC 8628 conditions are returned as the sentinels
// above; the handler maps them to the spec's error codes.
func (s *DeviceAuthService) Poll(
	ctx context.Context,
	deviceCode, ip, userAgent string,
) (*IssuedSession, error) {
	digest := sha256.Sum256([]byte(deviceCode))
	row, err := s.authz.GetByDeviceCodeHash(ctx, digest[:])
	if err != nil {
		// Unknown code is reported as expired so a caller cannot tell
		// "never existed" from "lapsed" and probe for live codes.
		return nil, ErrDeviceAuthExpired
	}

	now := time.Now().UTC()
	if row.Expired(now) {
		return nil, ErrDeviceAuthExpired
	}
	// The interval check runs before the state switch so a client that
	// hammers the endpoint is slowed whatever the state is.
	tooFast := row.LastPolledAt != nil &&
		now.Sub(*row.LastPolledAt) < s.policy.PollInterval
	_ = s.authz.TouchPolled(ctx, row.ID, now)
	if tooFast {
		return nil, ErrDeviceAuthSlowDown
	}

	switch row.State {
	case storage.DeviceAuthPending:
		return nil, ErrDeviceAuthPending
	case storage.DeviceAuthDenied:
		return nil, ErrDeviceAuthDenied
	case storage.DeviceAuthApproved:
		return s.redeem(ctx, row, ip, userAgent)
	default:
		// redeemed or expired: the code has had its one use.
		return nil, ErrDeviceAuthExpired
	}
}

// redeem issues the session and claims the authorization.
//
// The session is created first and revoked if the claim loses, rather
// than the other way round, because the schema only lets a `redeemed`
// row exist alongside the session it produced. The loser of a
// concurrent poll therefore creates a session that is revoked before
// it is ever returned to anyone.
func (s *DeviceAuthService) redeem(
	ctx context.Context,
	row *storage.DeviceAuthorization,
	ip, userAgent string,
) (*IssuedSession, error) {
	if row.DecidedBy == nil {
		// The CHECK constraint makes this unreachable; treat a row
		// that somehow lacks an approver as unusable rather than
		// minting a session with no one to attribute it to.
		return nil, ErrDeviceAuthExpired
	}
	issued, err := s.sessions.IssueDevice(ctx, *row.DecidedBy, ip, userAgent)
	if err != nil {
		return nil, fmt.Errorf("services: issue device session: %w", err)
	}
	if err := s.authz.Redeem(ctx, row.ID, issued.Session.ID); err != nil {
		// Lost the race, or the row moved on. Drop the session we just
		// made so it can never be used, then report the code as spent.
		_ = s.sessions.RevokeByID(ctx, issued.Session.ID)
		_ = s.audit.Append(ctx, &storage.AuditEvent{
			Actor:         "user:" + row.DecidedBy.String(),
			Action:        "auth.device.redeem_lost",
			Resource:      "device_authorization:" + row.ID.String(),
			Status:        storage.AuditStatusFailure,
			CorrelationID: row.ID,
			Metadata: map[string]any{
				"session_id":  issued.Session.ID.String(),
				"client_name": row.ClientName,
			},
		})
		return nil, ErrDeviceAuthExpired
	}

	_ = s.audit.Append(ctx, &storage.AuditEvent{
		Actor:         "user:" + row.DecidedBy.String(),
		Action:        "auth.device.redeem",
		Resource:      "device_authorization:" + row.ID.String(),
		Status:        storage.AuditStatusSuccess,
		CorrelationID: row.ID,
		Metadata: map[string]any{
			"session_id":  issued.Session.ID.String(),
			"client_name": row.ClientName,
			"user_id":     row.DecidedBy.String(),
			"expires_at":  issued.AbsoluteExpiry.Format(time.RFC3339Nano),
		},
	})
	return issued, nil
}

// newDeviceCode returns the plaintext code and its SHA-256.
func newDeviceCode() (string, []byte, error) {
	raw := make([]byte, deviceCodeBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, fmt.Errorf("services: mint device code: %w", err)
	}
	code := base64.RawURLEncoding.EncodeToString(raw)
	digest := sha256.Sum256([]byte(code))
	return code, digest[:], nil
}

// newUserCode returns a code shaped `XXXX-XXXX`.
func newUserCode() (string, error) {
	limit := big.NewInt(int64(len(userCodeAlphabet)))
	out := make([]byte, 0, userCodeLength+1)
	for i := 0; i < userCodeLength; i++ {
		if i == userCodeLength/2 {
			out = append(out, userCodeGroupSep[0])
		}
		n, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return "", fmt.Errorf("services: mint user code: %w", err)
		}
		out = append(out, userCodeAlphabet[n.Int64()])
	}
	return string(out), nil
}

// NormalizeUserCode accepts what a person is likely to type: any case,
// with or without the separator, with stray spaces.
func NormalizeUserCode(in string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(in) {
		if strings.ContainsRune(userCodeAlphabet, r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// hashUserCode normalizes then hashes, so the stored digest does not
// depend on how the code was typed.
func hashUserCode(in string) []byte {
	digest := sha256.Sum256([]byte(NormalizeUserCode(in)))
	return digest[:]
}
