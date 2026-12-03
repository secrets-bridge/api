// Device links (api#353): pairing a phone from the console.
//
// A pairing moves pending -> claimed -> confirmed -> delivered, or to
// cancelled. Every transition is one conditional UPDATE, so a code or
// a poll token can't be used twice and a pairing can't skip a step.
// Codes and poll tokens are stored as SHA-256 only.

package storage

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrDevicePairingNotFound covers unknown, expired and wrong-state
// pairings alike, so a caller can't tell them apart.
var ErrDevicePairingNotFound = errors.New("storage: device pairing not found")

// ErrUserDeviceNotFound is returned when a device isn't the caller's
// or was already removed.
var ErrUserDeviceNotFound = errors.New("storage: user device not found")

// DevicePairing is one "Link a phone" attempt.
type DevicePairing struct {
	ID         uuid.UUID
	UserID     uuid.UUID
	Status     string
	DeviceName string
	Platform   string
	MatchCode  string
	DeviceID   *uuid.UUID
	ExpiresAt  time.Time
	CreatedAt  time.Time
}

// UserDevice is a linked phone.
type UserDevice struct {
	ID               uuid.UUID
	UserID           uuid.UUID
	SessionID        uuid.UUID
	Name             string
	Platform         string
	CreatedAt        time.Time
	SessionExpiresAt time.Time
}

// DeviceLinks is the Postgres repository for both tables.
type DeviceLinks struct {
	pool *Pool
}

// NewDeviceLinks binds the repository to the pool.
func NewDeviceLinks(pool *Pool) *DeviceLinks { return &DeviceLinks{pool: pool} }

const pairingCols = `id, user_id, status, COALESCE(device_name, ''), COALESCE(platform, ''),
	COALESCE(match_code, ''), device_id, expires_at, created_at`

func scanPairing(row pgx.Row) (*DevicePairing, error) {
	var p DevicePairing
	if err := row.Scan(&p.ID, &p.UserID, &p.Status, &p.DeviceName, &p.Platform,
		&p.MatchCode, &p.DeviceID, &p.ExpiresAt, &p.CreatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrDevicePairingNotFound
		}
		return nil, err
	}
	return &p, nil
}

// CreatePairing stores a new pending pairing.
func (r *DeviceLinks) CreatePairing(ctx context.Context, userID uuid.UUID, codeHash []byte, expiresAt time.Time) (*DevicePairing, error) {
	p, err := scanPairing(r.pool.QueryRow(ctx, `
		INSERT INTO device_pairings (user_id, code_hash, expires_at)
		VALUES ($1, $2, $3)
		RETURNING `+pairingCols, userID, codeHash, expiresAt.UTC()))
	if err != nil {
		return nil, fmt.Errorf("storage: create device pairing: %w", err)
	}
	return p, nil
}

// ClaimPairing moves a live pending pairing to claimed. The phone gets
// a fresh window to wait for the confirm.
func (r *DeviceLinks) ClaimPairing(ctx context.Context, codeHash []byte, name, platform, matchCode string, pollHash []byte, expiresAt time.Time) (*DevicePairing, error) {
	return scanPairing(r.pool.QueryRow(ctx, `
		UPDATE device_pairings
		   SET status = 'claimed', device_name = $2, platform = $3, match_code = $4,
		       poll_hash = $5, claimed_at = now(), expires_at = $6
		 WHERE code_hash = $1 AND status = 'pending' AND expires_at > now()
		RETURNING `+pairingCols, codeHash, name, platform, matchCode, pollHash, expiresAt.UTC()))
}

// GetPairingForUser returns one of the user's pairings, in any state.
func (r *DeviceLinks) GetPairingForUser(ctx context.Context, userID, id uuid.UUID) (*DevicePairing, error) {
	return scanPairing(r.pool.QueryRow(ctx, `
		SELECT `+pairingCols+` FROM device_pairings WHERE id = $1 AND user_id = $2`, id, userID))
}

// ConfirmPairing moves a live claimed pairing to confirmed.
func (r *DeviceLinks) ConfirmPairing(ctx context.Context, userID, id uuid.UUID, expiresAt time.Time) (*DevicePairing, error) {
	return scanPairing(r.pool.QueryRow(ctx, `
		UPDATE device_pairings
		   SET status = 'confirmed', confirmed_at = now(), expires_at = $3
		 WHERE id = $1 AND user_id = $2 AND status = 'claimed' AND expires_at > now()
		RETURNING `+pairingCols, id, userID, expiresAt.UTC()))
}

// CancelPairing ends a pairing that hasn't been delivered.
func (r *DeviceLinks) CancelPairing(ctx context.Context, userID, id uuid.UUID) error {
	tag, err := r.pool.Exec(ctx, `
		UPDATE device_pairings SET status = 'cancelled'
		 WHERE id = $1 AND user_id = $2 AND status IN ('pending', 'claimed', 'confirmed')`, id, userID)
	if err != nil {
		return fmt.Errorf("storage: cancel device pairing: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrDevicePairingNotFound
	}
	return nil
}

// PollPairing returns the pairing the phone is waiting on, matched by
// id AND poll token, while it's live.
func (r *DeviceLinks) PollPairing(ctx context.Context, id uuid.UUID, pollHash []byte) (*DevicePairing, error) {
	return scanPairing(r.pool.QueryRow(ctx, `
		SELECT `+pairingCols+` FROM device_pairings
		 WHERE id = $1 AND poll_hash = $2 AND status IN ('claimed', 'confirmed') AND expires_at > now()`,
		id, pollHash))
}

// DeliverPairing moves a confirmed pairing to delivered and records
// the device, in one statement. It fails if another poll won.
func (r *DeviceLinks) DeliverPairing(ctx context.Context, id uuid.UUID, pollHash []byte, sessionID uuid.UUID) (*UserDevice, error) {
	var d UserDevice
	err := r.pool.QueryRow(ctx, `
		WITH p AS (
			UPDATE device_pairings
			   SET status = 'delivered', delivered_at = now()
			 WHERE id = $1 AND poll_hash = $2 AND status = 'confirmed' AND expires_at > now()
			RETURNING id, user_id, device_name, platform
		), d AS (
			INSERT INTO user_devices (user_id, session_id, name, platform)
			SELECT user_id, $3, device_name, platform FROM p
			RETURNING id, user_id, session_id, name, platform, created_at
		)
		SELECT id, user_id, session_id, name, platform, created_at FROM d`,
		id, pollHash, sessionID).Scan(&d.ID, &d.UserID, &d.SessionID, &d.Name, &d.Platform, &d.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrDevicePairingNotFound
		}
		return nil, fmt.Errorf("storage: deliver device pairing: %w", err)
	}
	if _, err := r.pool.Exec(ctx, `UPDATE device_pairings SET device_id = $2 WHERE id = $1`, id, d.ID); err != nil {
		return nil, fmt.Errorf("storage: link pairing to device: %w", err)
	}
	return &d, nil
}

// ListDevices returns the user's linked devices whose session is live.
func (r *DeviceLinks) ListDevices(ctx context.Context, userID uuid.UUID) ([]*UserDevice, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT d.id, d.user_id, d.session_id, d.name, d.platform, d.created_at, s.expires_at
		  FROM user_devices d JOIN sessions s ON s.id = d.session_id
		 WHERE d.user_id = $1 AND d.removed_at IS NULL
		   AND s.revoked_at IS NULL AND s.expires_at > now()
		 ORDER BY d.created_at DESC`, userID)
	if err != nil {
		return nil, fmt.Errorf("storage: list devices: %w", err)
	}
	defer rows.Close()
	var out []*UserDevice
	for rows.Next() {
		var d UserDevice
		if err := rows.Scan(&d.ID, &d.UserID, &d.SessionID, &d.Name, &d.Platform, &d.CreatedAt, &d.SessionExpiresAt); err != nil {
			return nil, fmt.Errorf("storage: scan device: %w", err)
		}
		out = append(out, &d)
	}
	return out, rows.Err()
}

// RemoveDevice marks the user's device removed and returns its session
// id, so the caller revokes that session.
func (r *DeviceLinks) RemoveDevice(ctx context.Context, userID, id uuid.UUID) (uuid.UUID, error) {
	var sid uuid.UUID
	err := r.pool.QueryRow(ctx, `
		UPDATE user_devices SET removed_at = now()
		 WHERE id = $1 AND user_id = $2 AND removed_at IS NULL
		RETURNING session_id`, id, userID).Scan(&sid)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, ErrUserDeviceNotFound
	}
	if err != nil {
		return uuid.Nil, fmt.Errorf("storage: remove device: %w", err)
	}
	return sid, nil
}
