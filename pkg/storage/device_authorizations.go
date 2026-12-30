// Device authorization grant state (api#374, RFC 8628).
//
// Hard rules respected:
//   - Both codes are stored as SHA-256, never plaintext. The
//     device_code is 32 bytes from crypto/rand and is the real secret.
//     The user_code is short enough for a person to type, so its hash
//     is brute-forceable; its protection comes from a short lifetime,
//     single use, and the rate limit on the approval lookup.
//   - State never moves backwards. A row that reaches `redeemed` keeps
//     its row for the audit trail rather than being deleted.
//   - Redemption is single-shot, enforced by an atomic UPDATE whose
//     WHERE clause names the state it expects, the same shape
//     secret_wraps uses for one-shot consumption.

package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// DeviceAuthorizationState is the device_authorizations.state column.
type DeviceAuthorizationState string

const (
	// DeviceAuthPending is awaiting a person's decision.
	DeviceAuthPending DeviceAuthorizationState = "pending"
	// DeviceAuthApproved is approved but not yet exchanged for a session.
	DeviceAuthApproved DeviceAuthorizationState = "approved"
	// DeviceAuthDenied was refused by the person who saw it.
	DeviceAuthDenied DeviceAuthorizationState = "denied"
	// DeviceAuthRedeemed has produced its one session.
	DeviceAuthRedeemed DeviceAuthorizationState = "redeemed"
	// DeviceAuthExpired ran out of time before a decision.
	DeviceAuthExpired DeviceAuthorizationState = "expired"
)

// DeviceAuthorization mirrors a row in device_authorizations.
type DeviceAuthorization struct {
	ID             uuid.UUID
	DeviceCodeHash []byte
	UserCodeHash   []byte
	ClientName     string
	RequestedScope []string
	State          DeviceAuthorizationState
	DecidedBy      *uuid.UUID
	DecidedAt      *time.Time
	SessionID      *uuid.UUID
	CreatedAt      time.Time
	UpdatedAt      time.Time
	ExpiresAt      time.Time
	LastPolledAt   *time.Time
}

// Expired reports whether the row is past its deadline by wall clock,
// whatever `State` says. The sweeper that writes `expired` is hygiene;
// this is what the read paths trust, so a lapsed sweeper can never let
// a stale authorization be approved or redeemed.
func (d *DeviceAuthorization) Expired(now time.Time) bool {
	return !d.ExpiresAt.After(now)
}

// ErrDeviceAuthNotClaimable is returned when a redemption loses the
// race or the row was not in `approved` to begin with.
var ErrDeviceAuthNotClaimable = errors.New("storage: device authorization not claimable")

// DeviceAuthorizationRepository is the public surface.
type DeviceAuthorizationRepository interface {
	Create(ctx context.Context, d *DeviceAuthorization) error
	GetByDeviceCodeHash(ctx context.Context, hash []byte) (*DeviceAuthorization, error)
	GetByUserCodeHash(ctx context.Context, hash []byte) (*DeviceAuthorization, error)
	Decide(ctx context.Context, id, approver uuid.UUID, approved bool, at time.Time) error
	Redeem(ctx context.Context, id, sessionID uuid.UUID) error
	TouchPolled(ctx context.Context, id uuid.UUID, at time.Time) error
	ExpireStale(ctx context.Context, now time.Time) (int, error)
}

// DeviceAuthorizations is the Postgres implementation.
type DeviceAuthorizations struct {
	pool *Pool
}

// NewDeviceAuthorizations binds the repository to the pool.
func NewDeviceAuthorizations(pool *Pool) *DeviceAuthorizations {
	return &DeviceAuthorizations{pool: pool}
}

const deviceAuthColumns = `id, device_code_hash, user_code_hash, client_name, requested_scope,
	state, decided_by, decided_at, session_id, created_at, updated_at, expires_at, last_polled_at`

// Create inserts a pending authorization.
func (r *DeviceAuthorizations) Create(ctx context.Context, d *DeviceAuthorization) error {
	if len(d.DeviceCodeHash) == 0 || len(d.UserCodeHash) == 0 {
		return errors.New("storage: device authorization code hashes required")
	}
	if d.ClientName == "" {
		return errors.New("storage: device authorization client_name required")
	}
	if d.ExpiresAt.IsZero() {
		return errors.New("storage: device authorization expires_at required")
	}
	scope := d.RequestedScope
	if scope == nil {
		scope = []string{}
	}
	raw, err := json.Marshal(scope)
	if err != nil {
		return fmt.Errorf("storage: encode requested scope: %w", err)
	}
	const q = `
		INSERT INTO device_authorizations
		    (device_code_hash, user_code_hash, client_name, requested_scope, expires_at)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id, state, created_at, updated_at`
	if err := r.pool.QueryRow(ctx, q,
		d.DeviceCodeHash, d.UserCodeHash, d.ClientName, raw, d.ExpiresAt.UTC(),
	).Scan(&d.ID, &d.State, &d.CreatedAt, &d.UpdatedAt); err != nil {
		return fmt.Errorf("storage: create device authorization: %w", err)
	}
	return nil
}

// GetByDeviceCodeHash is the poll path.
func (r *DeviceAuthorizations) GetByDeviceCodeHash(ctx context.Context, hash []byte) (*DeviceAuthorization, error) {
	return r.getBy(ctx, "device_code_hash", hash)
}

// GetByUserCodeHash is the approval-page path.
func (r *DeviceAuthorizations) GetByUserCodeHash(ctx context.Context, hash []byte) (*DeviceAuthorization, error) {
	return r.getBy(ctx, "user_code_hash", hash)
}

func (r *DeviceAuthorizations) getBy(ctx context.Context, column string, hash []byte) (*DeviceAuthorization, error) {
	if len(hash) == 0 {
		return nil, ErrNotFound
	}
	// column is one of two package-local literals, never caller input.
	q := `SELECT ` + deviceAuthColumns + ` FROM device_authorizations WHERE ` + column + ` = $1`
	var (
		d     DeviceAuthorization
		scope []byte
	)
	if err := r.pool.QueryRow(ctx, q, hash).Scan(
		&d.ID, &d.DeviceCodeHash, &d.UserCodeHash, &d.ClientName, &scope,
		&d.State, &d.DecidedBy, &d.DecidedAt, &d.SessionID,
		&d.CreatedAt, &d.UpdatedAt, &d.ExpiresAt, &d.LastPolledAt,
	); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("storage: get device authorization: %w", err)
	}
	if len(scope) > 0 {
		if err := json.Unmarshal(scope, &d.RequestedScope); err != nil {
			return nil, fmt.Errorf("storage: decode requested scope: %w", err)
		}
	}
	if d.RequestedScope == nil {
		d.RequestedScope = []string{}
	}
	return &d, nil
}

// Decide records a person's approval or refusal. Only a pending row
// that has not lapsed can be decided, so a late click on a stale
// approval page cannot revive it.
func (r *DeviceAuthorizations) Decide(
	ctx context.Context,
	id, approver uuid.UUID,
	approved bool,
	at time.Time,
) error {
	next := DeviceAuthDenied
	if approved {
		next = DeviceAuthApproved
	}
	const q = `
		UPDATE device_authorizations
		SET state = $1, decided_by = $2, decided_at = $3
		WHERE id = $4 AND state = 'pending' AND expires_at > $3`
	tag, err := r.pool.Exec(ctx, q, string(next), approver, at.UTC(), id)
	if err != nil {
		return fmt.Errorf("storage: decide device authorization: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrDeviceAuthNotClaimable
	}
	return nil
}

// Redeem attaches the session this authorization produced. The WHERE
// clause is the single-shot gate: two concurrent polls both reach it,
// and exactly one sees `state = 'approved'`. The loser gets
// ErrDeviceAuthNotClaimable and its caller must revoke the session it
// had already created, which is why the caller creates the session
// first and cleans up on this error rather than the other way round.
func (r *DeviceAuthorizations) Redeem(ctx context.Context, id, sessionID uuid.UUID) error {
	const q = `
		UPDATE device_authorizations
		SET state = 'redeemed', session_id = $1
		WHERE id = $2 AND state = 'approved'`
	tag, err := r.pool.Exec(ctx, q, sessionID, id)
	if err != nil {
		return fmt.Errorf("storage: redeem device authorization: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrDeviceAuthNotClaimable
	}
	return nil
}

// TouchPolled records the last poll so the service can enforce the
// RFC 8628 `interval` and answer `slow_down`.
func (r *DeviceAuthorizations) TouchPolled(ctx context.Context, id uuid.UUID, at time.Time) error {
	const q = `UPDATE device_authorizations SET last_polled_at = $1 WHERE id = $2`
	if _, err := r.pool.Exec(ctx, q, at.UTC(), id); err != nil {
		return fmt.Errorf("storage: touch device authorization poll: %w", err)
	}
	return nil
}

// ExpireStale marks lapsed pending and approved rows. Hygiene only:
// every read path already refuses a row past `expires_at`.
func (r *DeviceAuthorizations) ExpireStale(ctx context.Context, now time.Time) (int, error) {
	const q = `
		UPDATE device_authorizations
		SET state = 'expired'
		WHERE state IN ('pending', 'approved') AND expires_at <= $1`
	tag, err := r.pool.Exec(ctx, q, now.UTC())
	if err != nil {
		return 0, fmt.Errorf("storage: expire device authorizations: %w", err)
	}
	return int(tag.RowsAffected()), nil
}
