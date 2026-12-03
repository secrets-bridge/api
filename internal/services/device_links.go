// Device links (api#353): sign in to the mobile app by scanning a code
// from the console.
//
//  1. Start (console, fresh second factor): a one-time 8-character code,
//     2 minutes, stored as SHA-256. The console shows it as a QR code
//     with the server address, and as text to type.
//  2. Claim (phone, no session): the phone sends the code, its name and
//     platform, and gets a 4-digit match code plus a poll token.
//  3. Confirm (console, fresh second factor): the person checks that the
//     phone shows the same match code and links it.
//  4. Collect (phone): the phone polls with its token. Once confirmed it
//     gets its own session, once, and the device is listed.
//
// Someone who photographs the QR and claims first gets a match code the
// person's own phone doesn't show, so the person doesn't confirm.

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
	"unicode"

	"github.com/google/uuid"

	"github.com/secrets-bridge/api/pkg/storage"
)

// Device link timings.
const (
	DevicePairingCodeTTL = 2 * time.Minute
	DevicePairingWaitTTL = 2 * time.Minute
	DeviceSessionTTL     = 30 * 24 * time.Hour
)

// pairingAlphabet is Crockford base32: no I, L, O or U to misread.
const pairingAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// Device link errors. ErrDeviceLinkNotFound covers unknown, expired,
// used and wrong-state codes alike.
var (
	ErrDeviceLinkNotFound = errors.New("services: device link not found")
	ErrDeviceLinkPending  = errors.New("services: device link not confirmed yet")
	ErrDeviceLinkInput    = errors.New("services: device link input invalid")
)

// DeviceLinkRepo is what the service needs from storage.
type DeviceLinkRepo interface {
	CreatePairing(ctx context.Context, userID uuid.UUID, codeHash []byte, expiresAt time.Time) (*storage.DevicePairing, error)
	ClaimPairing(ctx context.Context, codeHash []byte, name, platform, matchCode string, pollHash []byte, expiresAt time.Time) (*storage.DevicePairing, error)
	GetPairingForUser(ctx context.Context, userID, id uuid.UUID) (*storage.DevicePairing, error)
	ConfirmPairing(ctx context.Context, userID, id uuid.UUID, expiresAt time.Time) (*storage.DevicePairing, error)
	CancelPairing(ctx context.Context, userID, id uuid.UUID) error
	PollPairing(ctx context.Context, id uuid.UUID, pollHash []byte) (*storage.DevicePairing, error)
	DeliverPairing(ctx context.Context, id uuid.UUID, pollHash []byte, sessionID uuid.UUID) (*storage.UserDevice, error)
	ListDevices(ctx context.Context, userID uuid.UUID) ([]*storage.UserDevice, error)
	RemoveDevice(ctx context.Context, userID, id uuid.UUID) (uuid.UUID, error)
}

// DeviceLinkService runs the pairing.
type DeviceLinkService struct {
	repo     DeviceLinkRepo
	sessions *SessionService
	audit    storage.AuditEventRepository
}

// NewDeviceLinkService binds the dependencies.
func NewDeviceLinkService(repo DeviceLinkRepo, sessions *SessionService, audit storage.AuditEventRepository) *DeviceLinkService {
	return &DeviceLinkService{repo: repo, sessions: sessions, audit: audit}
}

// StartedPairing is returned once; the code is never stored in plain.
type StartedPairing struct {
	Pairing *storage.DevicePairing
	Code    string // formatted XXXX-XXXX
}

// ClaimedPairing is what the phone gets back from a claim.
type ClaimedPairing struct {
	PairingID uuid.UUID
	MatchCode string
	PollToken string
	ExpiresAt time.Time
}

// CollectedDevice is the phone's session, handed over once.
type CollectedDevice struct {
	Device  *storage.UserDevice
	Session *IssuedSession
}

// Start creates a pending pairing for the signed-in user.
func (s *DeviceLinkService) Start(ctx context.Context, userID uuid.UUID) (*StartedPairing, error) {
	raw := make([]byte, 8)
	for i := range raw {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(pairingAlphabet))))
		if err != nil {
			return nil, fmt.Errorf("services: pairing code: %w", err)
		}
		raw[i] = pairingAlphabet[n.Int64()]
	}
	code := string(raw)
	p, err := s.repo.CreatePairing(ctx, userID, hashToken(code), time.Now().Add(DevicePairingCodeTTL))
	if err != nil {
		return nil, err
	}
	s.auditEvent(ctx, "user:"+userID.String(), "device.pairing_started", p.ID, map[string]any{"user_id": userID.String()})
	return &StartedPairing{Pairing: p, Code: code[:4] + "-" + code[4:]}, nil
}

// NormalizePairingCode uppercases, drops separators and maps the
// letters people confuse onto the digits Crockford base32 uses.
func NormalizePairingCode(in string) (string, bool) {
	var b strings.Builder
	for _, r := range strings.ToUpper(in) {
		switch {
		case r == '-' || unicode.IsSpace(r):
			continue
		case r == 'O':
			r = '0'
		case r == 'I' || r == 'L':
			r = '1'
		}
		if !strings.ContainsRune(pairingAlphabet, r) {
			return "", false
		}
		b.WriteRune(r)
	}
	out := b.String()
	return out, len(out) == 8
}

// Claim is called by the phone with the code it scanned or typed.
func (s *DeviceLinkService) Claim(ctx context.Context, code, name, platform string) (*ClaimedPairing, error) {
	norm, ok := NormalizePairingCode(code)
	if !ok {
		return nil, ErrDeviceLinkNotFound
	}
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 {
		return nil, ErrDeviceLinkInput
	}
	switch platform {
	case "android", "ios":
	default:
		return nil, ErrDeviceLinkInput
	}
	n, err := rand.Int(rand.Reader, big.NewInt(10000))
	if err != nil {
		return nil, fmt.Errorf("services: match code: %w", err)
	}
	match := fmt.Sprintf("%04d", n.Int64())
	poll, err := randomToken()
	if err != nil {
		return nil, err
	}
	p, err := s.repo.ClaimPairing(ctx, hashToken(norm), name, platform, match, hashToken(poll), time.Now().Add(DevicePairingWaitTTL))
	if err != nil {
		if errors.Is(err, storage.ErrDevicePairingNotFound) {
			return nil, ErrDeviceLinkNotFound
		}
		return nil, err
	}
	s.auditEvent(ctx, "user:"+p.UserID.String(), "device.pairing_claimed", p.ID,
		map[string]any{"user_id": p.UserID.String(), "name": name, "platform": platform})
	return &ClaimedPairing{PairingID: p.ID, MatchCode: match, PollToken: poll, ExpiresAt: p.ExpiresAt}, nil
}

// Get returns one of the user's pairings for the console to poll.
func (s *DeviceLinkService) Get(ctx context.Context, userID, id uuid.UUID) (*storage.DevicePairing, error) {
	p, err := s.repo.GetPairingForUser(ctx, userID, id)
	if errors.Is(err, storage.ErrDevicePairingNotFound) {
		return nil, ErrDeviceLinkNotFound
	}
	return p, err
}

// Confirm links the claimed phone after the person compared codes.
func (s *DeviceLinkService) Confirm(ctx context.Context, userID, id uuid.UUID) (*storage.DevicePairing, error) {
	p, err := s.repo.ConfirmPairing(ctx, userID, id, time.Now().Add(DevicePairingWaitTTL))
	if err != nil {
		if errors.Is(err, storage.ErrDevicePairingNotFound) {
			return nil, ErrDeviceLinkNotFound
		}
		return nil, err
	}
	s.auditEvent(ctx, "user:"+userID.String(), "device.pairing_confirmed", p.ID,
		map[string]any{"user_id": userID.String(), "name": p.DeviceName, "platform": p.Platform})
	return p, nil
}

// Cancel ends a pairing that hasn't been collected.
func (s *DeviceLinkService) Cancel(ctx context.Context, userID, id uuid.UUID) error {
	if err := s.repo.CancelPairing(ctx, userID, id); err != nil {
		if errors.Is(err, storage.ErrDevicePairingNotFound) {
			return ErrDeviceLinkNotFound
		}
		return err
	}
	s.auditEvent(ctx, "user:"+userID.String(), "device.pairing_cancelled", id, map[string]any{"user_id": userID.String()})
	return nil
}

// Collect is the phone's poll. It returns ErrDeviceLinkPending until
// the person confirms, then the session, exactly once.
func (s *DeviceLinkService) Collect(ctx context.Context, id uuid.UUID, pollToken, ip, userAgent string) (*CollectedDevice, error) {
	if pollToken == "" {
		return nil, ErrDeviceLinkNotFound
	}
	h := hashToken(pollToken)
	p, err := s.repo.PollPairing(ctx, id, h)
	if err != nil {
		if errors.Is(err, storage.ErrDevicePairingNotFound) {
			return nil, ErrDeviceLinkNotFound
		}
		return nil, err
	}
	if p.Status != "confirmed" {
		return nil, ErrDeviceLinkPending
	}
	issued, err := s.sessions.IssueForDevice(ctx, p.UserID, ip, userAgent, DeviceSessionTTL)
	if err != nil {
		return nil, err
	}
	dev, err := s.repo.DeliverPairing(ctx, id, h, issued.Session.ID)
	if err != nil {
		// Another poll won the race, or the pairing just expired: the
		// session we minted must not survive.
		_ = s.sessions.RevokeByID(ctx, issued.Session.ID)
		if errors.Is(err, storage.ErrDevicePairingNotFound) {
			return nil, ErrDeviceLinkNotFound
		}
		return nil, err
	}
	s.auditEvent(ctx, "user:"+p.UserID.String(), "device.linked", dev.ID, map[string]any{
		"user_id": p.UserID.String(), "device_id": dev.ID.String(), "pairing_id": id.String(),
		"session_id": issued.Session.ID.String(), "name": dev.Name, "platform": dev.Platform,
	})
	return &CollectedDevice{Device: dev, Session: issued}, nil
}

// List returns the user's linked devices.
func (s *DeviceLinkService) List(ctx context.Context, userID uuid.UUID) ([]*storage.UserDevice, error) {
	return s.repo.ListDevices(ctx, userID)
}

// Remove unlinks a device and ends its session at once.
func (s *DeviceLinkService) Remove(ctx context.Context, userID, id uuid.UUID) error {
	sid, err := s.repo.RemoveDevice(ctx, userID, id)
	if err != nil {
		if errors.Is(err, storage.ErrUserDeviceNotFound) {
			return ErrDeviceLinkNotFound
		}
		return err
	}
	if err := s.sessions.RevokeByID(ctx, sid); err != nil {
		return err
	}
	s.auditEvent(ctx, "user:"+userID.String(), "device.removed", id, map[string]any{
		"user_id": userID.String(), "device_id": id.String(), "session_id": sid.String(),
	})
	return nil
}

func (s *DeviceLinkService) auditEvent(ctx context.Context, actor, action string, id uuid.UUID, meta map[string]any) {
	_ = s.audit.Append(ctx, &storage.AuditEvent{
		Actor:    actor,
		Action:   action,
		Resource: "device:" + id.String(),
		Status:   storage.AuditStatusSuccess,
		Metadata: meta,
	})
}

func hashToken(v string) []byte {
	d := sha256.Sum256([]byte(v))
	return d[:]
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("services: poll token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
