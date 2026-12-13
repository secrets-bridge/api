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

// Agent mirrors a row in the agents table. The plaintext agent secret
// is NEVER stored — only its SHA-256 hash. The plaintext is returned to
// the admin exactly ONCE at mint time and from then on lives only in
// the K8s Secret / env vars the agent reads at startup.
type Agent struct {
	ID         uuid.UUID
	Name       string
	Scope      map[string]any
	Status     AgentStatus
	SecretHash []byte
	// PublicKey is the agent's X25519 public key (32 bytes) used by
	// the CP to seal wrap retrieval responses (Piece 8b). Required for
	// every agent that is not revoked (migration 0051); generated on
	// the customer side and bound at enrollment (skills#116).
	PublicKey          []byte
	PublicKeyAlgorithm string
	// PublicKeyVersion starts at 1 and goes up by one on each key
	// rotation (skills#116), the only way the key changes.
	PublicKeyVersion int
	LastSeenAt       *time.Time
	CreatedAt        time.Time
	UpdatedAt        time.Time

	// Agent Onboarding MVP (migration 0038) — all nullable/additive so
	// the certified mint path (which leaves them zero) is unaffected.
	// ProviderConnectionID binds an ENROLLED agent to exactly one
	// provider connection; it is set at enroll time and never changed.
	ProviderConnectionID *uuid.UUID
	ClusterName          string
	ProviderType         string
	Region               string
	AgentVersion         string
	PublicKeyFingerprint string
	Capabilities         []string
}

// AgentStatus is constrained by a CHECK in the schema. Migration 0003
// dropped the 'pending' value; migration 0038 widened it back with
// enrolled/error/disabled for the onboarding flow.
type AgentStatus string

const (
	AgentStatusEnrolled AgentStatus = "enrolled"
	AgentStatusActive   AgentStatus = "active"
	AgentStatusStale    AgentStatus = "stale"
	AgentStatusError    AgentStatus = "error"
	AgentStatusDisabled AgentStatus = "disabled"
	AgentStatusRevoked  AgentStatus = "revoked"
)

// AgentRepository is the read/write surface for the agents table.
type AgentRepository interface {
	// Create inserts a new agent with its hashed long-lived secret.
	// The caller (services.AgentService) generates the plaintext
	// secret and computes the hash before this call — the repository
	// never touches plaintext.
	Create(ctx context.Context, a *Agent) error

	// CreateEnrolled inserts an agent produced by the enrollment flow —
	// bound to a provider connection, carrying cluster/provider/region/
	// version/capabilities. Reuses the same secret_hash credential column
	// as Create; the certified mint path is unchanged.
	CreateEnrolled(ctx context.Context, a *Agent) error

	// Get returns one agent by ID.
	Get(ctx context.Context, id uuid.UUID) (*Agent, error)

	// GetByName returns one agent by its admin-chosen name.
	GetByName(ctx context.Context, name string) (*Agent, error)

	// List returns every agent ordered by created_at ASC.
	List(ctx context.Context) ([]*Agent, error)

	// TouchLastSeen records a heartbeat. No-op on revoked agents.
	TouchLastSeen(ctx context.Context, id uuid.UUID, at time.Time) error

	// RecordHeartbeat records a heartbeat plus optional runtime fields
	// (agent_version / last_status / capabilities). Nil pointers leave the
	// column unchanged. No-op on revoked agents. (api#179)
	RecordHeartbeat(ctx context.Context, id uuid.UUID, at time.Time, agentVersion, lastStatus *string, capabilities *[]string) error

	// RecordTransport stores the TLS version and key exchange the agent
	// reported (api#359; values already normalised) and returns the key
	// exchange stored before, "" when none. ErrNotFound for a missing or
	// revoked agent.
	RecordTransport(ctx context.Context, id uuid.UUID, tlsVersion, keyExchange string, at time.Time) (string, error)

	// Revoke sets status=revoked + revoked_at + revoked_by (api#179) and,
	// in the same statement, revokes any open key rotation token and
	// invalidates its challenges (skills#116).
	Revoke(ctx context.Context, id uuid.UUID, revokedBy string, at time.Time) (*AgentRevokeResult, error)

	// ListAdmin / GetAdmin are the admin read projection (onboarding
	// columns + provider-connection name; never credentials). (api#179)
	ListAdmin(ctx context.Context, f AgentAdminFilter) ([]*AgentAdminRow, error)
	GetAdmin(ctx context.Context, id uuid.UUID) (*AgentAdminRow, error)

	// UpdateStatus transitions an agent to a new status.
	UpdateStatus(ctx context.Context, id uuid.UUID, status AgentStatus) error

	// There is no method that sets the public key of an existing agent:
	// the key is bound at creation and changes only through
	// AgentKeyRotations.Rotate (skills#116).
}

// AgentRevokeResult counts what a revoke closed besides the agent.
type AgentRevokeResult struct {
	RotationTokensRevoked         int64
	RotationChallengesInvalidated int64
}

// ErrUnauthorized is returned when authentication material is presented
// for a known agent but does not match the stored hash.
var ErrUnauthorized = errors.New("storage: unauthorized")

// Agents is the Postgres implementation of AgentRepository.
type Agents struct {
	pool *Pool
}

// NewAgents binds an Agents repository to the given pool.
func NewAgents(pool *Pool) *Agents { return &Agents{pool: pool} }

// Create inserts a new agent row.
func (r *Agents) Create(ctx context.Context, a *Agent) error {
	if a.Name == "" {
		return errors.New("storage: agent Name is required")
	}
	if len(a.SecretHash) == 0 {
		return errors.New("storage: agent SecretHash is required")
	}
	if a.Status == "" {
		a.Status = AgentStatusActive
	}
	if a.Scope == nil {
		a.Scope = map[string]any{}
	}
	scope, err := json.Marshal(a.Scope)
	if err != nil {
		return fmt.Errorf("storage: marshal agent scope: %w", err)
	}

	// public_key_version starts at its default of 1. The schema refuses
	// an agent that is not revoked without a valid key, and a
	// fingerprint that is not the key's.
	const insertGenerated = `
		INSERT INTO agents (name, scope, status, secret_hash, public_key, public_key_algorithm, public_key_fingerprint)
		VALUES ($1, $2, $3, $4, $5, NULLIF($6, ''), NULLIF($7, ''))
		RETURNING id, public_key_version, created_at, updated_at`
	const insertWithID = `
		INSERT INTO agents (id, name, scope, status, secret_hash, public_key, public_key_algorithm, public_key_fingerprint)
		VALUES ($1, $2, $3, $4, $5, $6, NULLIF($7, ''), NULLIF($8, ''))
		RETURNING public_key_version, created_at, updated_at`

	var row pgx.Row
	if a.ID == uuid.Nil {
		row = r.pool.QueryRow(ctx, insertGenerated, a.Name, scope, a.Status, a.SecretHash, a.PublicKey, a.PublicKeyAlgorithm, a.PublicKeyFingerprint)
		return row.Scan(&a.ID, &a.PublicKeyVersion, &a.CreatedAt, &a.UpdatedAt)
	}
	row = r.pool.QueryRow(ctx, insertWithID, a.ID, a.Name, scope, a.Status, a.SecretHash, a.PublicKey, a.PublicKeyAlgorithm, a.PublicKeyFingerprint)
	return row.Scan(&a.PublicKeyVersion, &a.CreatedAt, &a.UpdatedAt)
}

// CreateEnrolled inserts an enrolled agent bound to a provider connection.
// The credential (secret_hash) is generated + hashed by the caller, exactly
// like Create. All the onboarding columns are nullable in the schema; empty
// values land as NULL (capabilities defaults to []).
func (r *Agents) CreateEnrolled(ctx context.Context, a *Agent) error {
	return insertEnrolledAgent(ctx, r.pool, a)
}

// insertEnrolledAgent is CreateEnrolled's body over q (the pool, or the
// enrollment transaction in AgentEnrollmentTokens.ConsumeAndCreateAgent).
func insertEnrolledAgent(ctx context.Context, q rowQuerier, a *Agent) error {
	if a.Name == "" {
		return errors.New("storage: agent Name is required")
	}
	if len(a.SecretHash) == 0 {
		return errors.New("storage: agent SecretHash is required")
	}
	if a.ProviderConnectionID == nil {
		return errors.New("storage: enrolled agent ProviderConnectionID is required")
	}
	if a.Status == "" {
		a.Status = AgentStatusEnrolled
	}
	if a.Scope == nil {
		a.Scope = map[string]any{}
	}
	scope, err := json.Marshal(a.Scope)
	if err != nil {
		return fmt.Errorf("storage: marshal agent scope: %w", err)
	}
	if a.Capabilities == nil {
		a.Capabilities = []string{}
	}
	caps, err := json.Marshal(a.Capabilities)
	if err != nil {
		return fmt.Errorf("storage: marshal agent capabilities: %w", err)
	}

	const insert = `
		INSERT INTO agents (
			name, scope, status, secret_hash, public_key, public_key_algorithm,
			provider_connection_id, cluster_name, provider_type, region,
			agent_version, public_key_fingerprint, capabilities)
		VALUES ($1, $2, $3, $4, $5, NULLIF($6, ''),
			$7, NULLIF($8, ''), NULLIF($9, ''), NULLIF($10, ''),
			NULLIF($11, ''), NULLIF($12, ''), $13)
		RETURNING id, public_key_version, created_at, updated_at`
	row := q.QueryRow(ctx, insert,
		a.Name, scope, a.Status, a.SecretHash, a.PublicKey, a.PublicKeyAlgorithm,
		a.ProviderConnectionID, a.ClusterName, a.ProviderType, a.Region,
		a.AgentVersion, a.PublicKeyFingerprint, caps)
	return row.Scan(&a.ID, &a.PublicKeyVersion, &a.CreatedAt, &a.UpdatedAt)
}

// Get fetches one agent by ID. Returns ErrNotFound when no row matches.
func (r *Agents) Get(ctx context.Context, id uuid.UUID) (*Agent, error) {
	const q = `
		SELECT id, name, scope, status, secret_hash,
		       public_key, COALESCE(public_key_algorithm, ''),
		       COALESCE(public_key_fingerprint, ''), public_key_version,
		       last_seen_at, created_at, updated_at
		FROM agents WHERE id = $1`
	return scanAgent(r.pool.QueryRow(ctx, q, id))
}

// GetByName fetches one agent by name. Names are UNIQUE in the schema.
func (r *Agents) GetByName(ctx context.Context, name string) (*Agent, error) {
	const q = `
		SELECT id, name, scope, status, secret_hash,
		       public_key, COALESCE(public_key_algorithm, ''),
		       COALESCE(public_key_fingerprint, ''), public_key_version,
		       last_seen_at, created_at, updated_at
		FROM agents WHERE name = $1`
	return scanAgent(r.pool.QueryRow(ctx, q, name))
}

// List returns every agent ordered by created_at ASC.
func (r *Agents) List(ctx context.Context) ([]*Agent, error) {
	const q = `
		SELECT id, name, scope, status, secret_hash,
		       public_key, COALESCE(public_key_algorithm, ''),
		       COALESCE(public_key_fingerprint, ''), public_key_version,
		       last_seen_at, created_at, updated_at
		FROM agents ORDER BY created_at ASC`
	rows, err := r.pool.Query(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("storage: list agents: %w", err)
	}
	defer rows.Close()

	var out []*Agent
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// TouchLastSeen records a heartbeat. Bumps updated_at via the trigger.
// A first heartbeat from an enrolled agent (api#178) also flips it active,
// same as the stale→active recovery.
func (r *Agents) TouchLastSeen(ctx context.Context, id uuid.UUID, at time.Time) error {
	const q = `
		UPDATE agents
		SET    last_seen_at = $2,
		       status = CASE WHEN status IN ('stale', 'enrolled') THEN 'active' ELSE status END
		WHERE  id = $1
		  AND  status != 'revoked'`
	tag, err := r.pool.Exec(ctx, q, id, at)
	if err != nil {
		return fmt.Errorf("storage: touch agent last seen: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// RecordHeartbeat is the richer heartbeat (api#179): last_seen + the same
// stale/enrolled→active flip, plus optional runtime fields the agent
// reports. Nil pointers leave that column unchanged. No-op on revoked.
func (r *Agents) RecordHeartbeat(ctx context.Context, id uuid.UUID, at time.Time, agentVersion, lastStatus *string, capabilities *[]string) error {
	var caps []byte
	if capabilities != nil {
		b, err := json.Marshal(*capabilities)
		if err != nil {
			return fmt.Errorf("storage: marshal capabilities: %w", err)
		}
		caps = b
	}
	const q = `
		UPDATE agents
		SET    last_seen_at  = $2,
		       status        = CASE WHEN status IN ('stale', 'enrolled') THEN 'active' ELSE status END,
		       agent_version = COALESCE($3, agent_version),
		       last_status   = COALESCE($4, last_status),
		       capabilities  = COALESCE($5, capabilities)
		WHERE  id = $1
		  AND  status != 'revoked'`
	tag, err := r.pool.Exec(ctx, q, id, at, agentVersion, lastStatus, caps)
	if err != nil {
		return fmt.Errorf("storage: record agent heartbeat: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// RecordTransport stores the reported transport and returns the key
// exchange stored before it. The CTE reads the row as it was before the
// UPDATE, under the row lock, so two heartbeats can't both see the same
// previous value.
func (r *Agents) RecordTransport(ctx context.Context, id uuid.UUID, tlsVersion, keyExchange string, at time.Time) (string, error) {
	const q = `
		WITH prev AS (
			SELECT transport_key_exchange FROM agents
			WHERE  id = $1 AND status != 'revoked'
			FOR UPDATE
		)
		UPDATE agents a
		SET    transport_tls_version  = $2,
		       transport_key_exchange = $3,
		       transport_reported_at  = $4
		FROM   prev
		WHERE  a.id = $1
		RETURNING COALESCE(prev.transport_key_exchange, '')`
	var before string
	if err := r.pool.QueryRow(ctx, q, id, tlsVersion, keyExchange, at).Scan(&before); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("storage: record agent transport: %w", err)
	}
	return before, nil
}

// Revoke sets status=revoked + revoked_at + revoked_by (actor identity).
// api#179 replaces bare UpdateStatus(revoked) for the admin revoke path.
// One statement, so a rotation can never be left open on a revoked agent.
func (r *Agents) Revoke(ctx context.Context, id uuid.UUID, revokedBy string, at time.Time) (*AgentRevokeResult, error) {
	const q = `
		WITH a AS (
			UPDATE agents
			SET    status = 'revoked', revoked_at = $2, revoked_by = NULLIF($3, '')
			WHERE  id = $1
			RETURNING id),
		t AS (
			UPDATE agent_key_rotation_tokens
			SET    revoked_at = $2, revoke_reason = 'agent_revoked'
			WHERE  agent_id IN (SELECT id FROM a) AND consumed_at IS NULL AND revoked_at IS NULL
			RETURNING id),
		c AS (
			UPDATE agent_key_rotation_challenges
			SET    invalidated_at = $2
			WHERE  agent_id IN (SELECT id FROM a) AND used_at IS NULL AND invalidated_at IS NULL
			RETURNING id)
		SELECT (SELECT count(*) FROM a), (SELECT count(*) FROM t), (SELECT count(*) FROM c)`
	var n int64
	var res AgentRevokeResult
	if err := r.pool.QueryRow(ctx, q, id, at, revokedBy).Scan(&n, &res.RotationTokensRevoked, &res.RotationChallengesInvalidated); err != nil {
		return nil, fmt.Errorf("storage: revoke agent: %w", err)
	}
	if n == 0 {
		return nil, ErrNotFound
	}
	return &res, nil
}

// UpdateStatus transitions an agent to a new status.
func (r *Agents) UpdateStatus(ctx context.Context, id uuid.UUID, status AgentStatus) error {
	const q = `UPDATE agents SET status = $2 WHERE id = $1`
	tag, err := r.pool.Exec(ctx, q, id, status)
	if err != nil {
		return fmt.Errorf("storage: update agent status: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func scanAgent(row interface {
	Scan(dest ...any) error
}) (*Agent, error) {
	var (
		a          Agent
		scopeRaw   []byte
		secretHash []byte
		publicKey  []byte
		lastSeen   *time.Time
	)
	err := row.Scan(&a.ID, &a.Name, &scopeRaw, &a.Status, &secretHash,
		&publicKey, &a.PublicKeyAlgorithm, &a.PublicKeyFingerprint, &a.PublicKeyVersion,
		&lastSeen, &a.CreatedAt, &a.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("storage: scan agent: %w", err)
	}
	if len(scopeRaw) > 0 {
		if err := json.Unmarshal(scopeRaw, &a.Scope); err != nil {
			return nil, fmt.Errorf("storage: unmarshal agent scope: %w", err)
		}
	}
	a.SecretHash = secretHash
	a.PublicKey = publicKey
	a.LastSeenAt = lastSeen
	return &a, nil
}
