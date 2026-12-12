package services

// GatewayService owns the Gateway registry (api#293): admin create, token
// mint and revoke, enrollment (E1), authentication of X-Gateway-Secret,
// heartbeat (E2), catalog (E3), connector approval and bindings.
//
// The credential model copies the agent one (agents.go,
// agent_enrollment.go): a one-time enrollment token and a long-lived
// secret, each returned once and stored only as a SHA-256 hash, compared
// in constant time, with a short Redis hash cache that revoke deletes.
// It shares no table, no cache key and no header with agents, so an agent
// credential never authenticates a Gateway and the reverse.
//
// Audit metadata is ids, enums and counts only. The token, the secret and
// their hashes never reach a log, an audit row or a response after mint.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/secrets-bridge/api/pkg/runtime"
	"github.com/secrets-bridge/api/pkg/storage"
)

// Gateway service errors. The handler maps each to a status and a closed
// error code.
var (
	ErrGatewayEnrollmentTokenInvalid  = errors.New("services: gateway enrollment token invalid")
	ErrGatewayEnrollmentTokenExpired  = errors.New("services: gateway enrollment token expired")
	ErrGatewayEnrollmentTokenConsumed = errors.New("services: gateway enrollment token already consumed")
	ErrGatewayEnrollmentTokenRevoked  = errors.New("services: gateway enrollment token revoked")
	ErrGatewayClusterMismatch         = errors.New("services: gateway cluster_name mismatch")
	ErrGatewayAlreadyEnrolled         = errors.New("services: gateway already enrolled")
	ErrGatewayInsecureTransport       = errors.New("services: gateway enrollment over plain http")
	ErrGatewayRevoked                 = errors.New("services: gateway revoked")
	ErrGatewayReplicaLimit            = errors.New("services: gateway replica limit")
	ErrGatewayBindingInvalid          = errors.New("services: gateway binding invalid")
)

// Tuning. TTL bounds copy agent enrollment (15m default, 1m to 24h).
const (
	gatewayTokenDefaultTTL = 15 * time.Minute
	gatewayTokenMinTTL     = time.Minute
	gatewayTokenMaxTTL     = 24 * time.Hour
	// GatewayReplicaWindow is how long a replica counts towards
	// max_replicas after its last heartbeat.
	GatewayReplicaWindow = storage.GatewayReplicaLiveWindow

	cacheKindGatewaySecretHash  = "gateway-hash"
	cacheKindGatewayAuthReject  = "gateway-auth-reject-audit"
	cacheKindGatewayEnrollRej   = "gateway-enroll-reject-audit"
	cacheKindGatewayReplicaLimt = "gateway-replica-limit-audit"
)

// GatewayStore is the storage surface the service needs.
type GatewayStore interface {
	Create(ctx context.Context, g *storage.Gateway) error
	Get(ctx context.Context, id uuid.UUID) (*storage.Gateway, error)
	GetAuth(ctx context.Context, id uuid.UUID) (storage.GatewayStatus, []byte, error)
	List(ctx context.Context, seenSince time.Time) ([]*storage.Gateway, error)
	GetView(ctx context.Context, id uuid.UUID, seenSince time.Time) (*storage.Gateway, error)
	ListConnectorSummaries(ctx context.Context) ([]*storage.GatewayConnectorSummary, error)
	CreateEnrollmentToken(ctx context.Context, t *storage.GatewayEnrollmentToken) error
	GetEnrollmentTokenByHash(ctx context.Context, hash []byte) (*storage.GatewayEnrollmentToken, error)
	GetEnrollmentToken(ctx context.Context, id uuid.UUID) (*storage.GatewayEnrollmentToken, error)
	ListEnrollmentTokens(ctx context.Context, gatewayID uuid.UUID) ([]*storage.GatewayEnrollmentToken, error)
	RevokeEnrollmentToken(ctx context.Context, id uuid.UUID, by string, at time.Time) error
	ConsumeTokenAndEnroll(ctx context.Context, tokenID uuid.UUID, at time.Time, secretHash []byte) (uuid.UUID, error)
	Revoke(ctx context.Context, id uuid.UUID, by string, at time.Time) (*storage.GatewayRevokeOutcome, error)
	SetEnabled(ctx context.Context, id uuid.UUID, enabled bool, at time.Time) (bool, *storage.GatewayRevokeOutcome, error)
	RecordHeartbeat(ctx context.Context, hb storage.GatewayHeartbeat, at, seenSince time.Time) (*storage.GatewayHeartbeatOutcome, error)
	ListReplicas(ctx context.Context, gatewayID uuid.UUID) ([]*storage.GatewayReplica, error)
	ListConnectors(ctx context.Context, gatewayID uuid.UUID) ([]*storage.GatewayConnector, error)
	GetConnector(ctx context.Context, id uuid.UUID) (*storage.GatewayConnector, error)
	ReplaceCatalog(ctx context.Context, gatewayID uuid.UUID, conns []storage.GatewayCatalogConnector, digest string, at time.Time) (*storage.GatewayCatalogOutcome, error)
	ApproveConnectorScope(ctx context.Context, gatewayID, connectorID uuid.UUID, digest, by string, at, seenSince time.Time) (*storage.GatewayApproveOutcome, error)
	ConnectorScope(ctx context.Context, gatewayID uuid.UUID, connectorName string, seenSince time.Time) (storage.GatewayConnectorScope, error)
	ReplaceDiscovery(ctx context.Context, in storage.DiscoveryReplace, at time.Time) (*storage.DiscoveryOutcome, error)
	GetSnapshot(ctx context.Context, gatewayID uuid.UUID, connectorName string) (*storage.GatewaySnapshot, error)
	SnapshotDiscoveredAt(ctx context.Context, gatewayID uuid.UUID) (map[uuid.UUID]time.Time, error)
	ConfirmTargetIdentity(ctx context.Context, gatewayID, connectorID uuid.UUID, targetID string) (*storage.GatewayTargetIdentityChange, *storage.GatewayConnector, error)
	CreateBinding(ctx context.Context, b *storage.GatewayBinding) error
	GetBinding(ctx context.Context, id uuid.UUID) (*storage.GatewayBinding, error)
	ListBindings(ctx context.Context, gatewayID *uuid.UUID) ([]*storage.GatewayBinding, error)
	ListBindingItems(ctx context.Context, f storage.BindingFilter) ([]storage.BindingItem, error)
	DeleteBinding(ctx context.Context, id uuid.UUID, at time.Time) ([]*storage.ObservationTask, error)
	EnvironmentProject(ctx context.Context, envID uuid.UUID) (uuid.UUID, error)
	SecretBoundToProject(ctx context.Context, secretID, projectID uuid.UUID) (bool, error)
	ProviderConnectionExists(ctx context.Context, id uuid.UUID) (bool, error)
	ProviderConnectionBound(ctx context.Context, id, projectID, environmentID uuid.UUID) (bool, error)
	// Discovery catalog and bind rules (api#308).
	ListCatalog(ctx context.Context, f storage.CatalogFilter) ([]storage.CatalogItem, error)
	GetDiscoveredTarget(ctx context.Context, connectorID uuid.UUID, targetID string) (*storage.DiscoveredTarget, error)
	EnvironmentBindInfo(ctx context.Context, envID uuid.UUID) (*storage.EnvironmentBindInfo, error)
	TeamCoveredByAny(ctx context.Context, roots []uuid.UUID, team uuid.UUID) (bool, error)
	CountBoundTargets(ctx context.Context, gatewayID uuid.UUID) (int, error)
	TargetBound(ctx context.Context, connectorID uuid.UUID, targetID string) (bool, error)
	GetProjectTeams(ctx context.Context, gatewayID, connectorID uuid.UUID) (*storage.GatewayProjectTeams, error)
	PutProjectTeams(ctx context.Context, gatewayID, connectorID uuid.UUID, mappings map[string][]uuid.UUID, by string, at time.Time) (*storage.GatewayMappingOutcome, error)
}

// GatewayService is the Gateway registry service.
type GatewayService struct {
	store GatewayStore
	audit storage.AuditEventRepository
	rdb   *runtime.Client
	now   func() time.Time

	secretHashCacheTTL time.Duration
	// discoveryLeaseTTL is the discovery lease TTL (api#308, decision
	// E-3): 60 to 900 seconds, default 300.
	discoveryLeaseTTL time.Duration

	// cache fronts the secret-hash check with a revocation tombstone and
	// a negative entry for unknown ids (skills#104).
	cache *credCache
}

// NewGatewayService builds the service. rdb may be nil (no cache, no
// audit rollup).
func NewGatewayService(store GatewayStore, audit storage.AuditEventRepository, rdb *runtime.Client) *GatewayService {
	s := &GatewayService{
		store: store, audit: audit, rdb: rdb, now: time.Now, secretHashCacheTTL: 60 * time.Second,
		discoveryLeaseTTL: storage.GatewayDiscoveryLeaseTTLDefault,
	}
	s.cache = newCredCache(rdb, cacheKindGatewaySecretHash, s.secretHashCacheTTL)
	return s
}

func (s *GatewayService) appendAudit(ctx context.Context, e *storage.AuditEvent) {
	_ = s.audit.Append(ctx, e)
}

func gatewayActor(id uuid.UUID) string { return "gateway:" + id.String() }

// ---- admin: create, tokens, revoke -------------------------------------

// CreateGatewayInput is the admin create body.
type CreateGatewayInput struct {
	Name             string
	Boundary         string
	EnvironmentID    *uuid.UUID
	MaxReplicas      int
	MaxInflightTasks int
	CreatedBy        string
}

// CreateGateway creates a pending Gateway with no credential.
func (s *GatewayService) CreateGateway(ctx context.Context, in CreateGatewayInput) (*storage.Gateway, error) {
	if !gatewayNameRe.MatchString(in.Name) {
		return nil, gatewayInvalid("name")
	}
	if !validLabel(in.Boundary, gatewayMaxBoundaryLen) {
		return nil, gatewayInvalid("boundary")
	}
	if in.MaxReplicas == 0 {
		in.MaxReplicas = 200
	}
	if in.MaxInflightTasks == 0 {
		in.MaxInflightTasks = 20
	}
	if in.MaxReplicas < 1 || in.MaxReplicas > 1000 {
		return nil, gatewayInvalid("max_replicas")
	}
	if in.MaxInflightTasks < 1 || in.MaxInflightTasks > 1000 {
		return nil, gatewayInvalid("max_inflight_tasks")
	}
	if in.EnvironmentID != nil {
		if _, err := s.store.EnvironmentProject(ctx, *in.EnvironmentID); err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				return nil, gatewayInvalid("environment_id")
			}
			return nil, err
		}
	}
	g := &storage.Gateway{
		Name: in.Name, Boundary: in.Boundary, EnvironmentID: in.EnvironmentID,
		MaxReplicas: in.MaxReplicas, MaxInflightTasks: in.MaxInflightTasks, CreatedBy: in.CreatedBy,
	}
	if err := s.store.Create(ctx, g); err != nil {
		if errors.Is(err, storage.ErrGatewayBindingReferenceNotFound) {
			return nil, gatewayInvalid("environment_id")
		}
		return nil, err
	}
	meta := map[string]any{
		"gateway_id": g.ID.String(), "name": g.Name,
		"max_replicas": g.MaxReplicas, "max_inflight_tasks": g.MaxInflightTasks,
	}
	if g.EnvironmentID != nil {
		meta["environment_id"] = g.EnvironmentID.String()
	}
	s.appendAudit(ctx, &storage.AuditEvent{
		Actor: auditActor(ctx, in.CreatedBy), Action: "gateway.create",
		Resource: gatewayActor(g.ID), Status: storage.AuditStatusSuccess, Metadata: meta,
	})
	return g, nil
}

// MintGatewayTokenInput is the admin token body.
type MintGatewayTokenInput struct {
	GatewayID           uuid.UUID
	ExpiresInSeconds    int
	ExpectedClusterName string
	CreatedBy           string
}

// MintedGatewayToken holds the plaintext token, returned exactly once.
type MintedGatewayToken struct {
	ID        uuid.UUID
	GatewayID uuid.UUID
	Token     string
	ExpiresAt time.Time
}

// MintEnrollmentToken mints a one-time token for a pending Gateway and
// stores only its hash.
func (s *GatewayService) MintEnrollmentToken(ctx context.Context, in MintGatewayTokenInput) (*MintedGatewayToken, error) {
	if in.ExpectedClusterName != "" && !gatewayClusterNameRe.MatchString(in.ExpectedClusterName) {
		return nil, gatewayInvalid("expected_cluster_name")
	}
	ttl := time.Duration(in.ExpiresInSeconds) * time.Second
	if in.ExpiresInSeconds <= 0 {
		ttl = gatewayTokenDefaultTTL
	}
	ttl = min(max(ttl, gatewayTokenMinTTL), gatewayTokenMaxTTL)

	raw, err := randomBytes(32)
	if err != nil {
		return nil, fmt.Errorf("gateways: random enrollment token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	hash := sha256.Sum256([]byte(token))
	expiresAt := s.now().UTC().Add(ttl)
	row := &storage.GatewayEnrollmentToken{
		GatewayID: in.GatewayID, TokenHash: hash[:], ExpectedClusterName: in.ExpectedClusterName,
		ExpiresAt: expiresAt, CreatedBy: in.CreatedBy,
	}
	if err := s.store.CreateEnrollmentToken(ctx, row); err != nil {
		if errors.Is(err, storage.ErrGatewayAlreadyEnrolled) {
			return nil, ErrGatewayAlreadyEnrolled
		}
		return nil, err
	}
	meta := map[string]any{
		"gateway_id": in.GatewayID.String(), "enrollment_token_id": row.ID.String(),
		"expires_at": expiresAt.Format(time.RFC3339),
	}
	if in.ExpectedClusterName != "" {
		meta["expected_cluster_name"] = in.ExpectedClusterName
	}
	s.appendAudit(ctx, &storage.AuditEvent{
		Actor: auditActor(ctx, in.CreatedBy), Action: "gateway.enrollment_token.create",
		Resource: gatewayActor(in.GatewayID), Status: storage.AuditStatusSuccess, Metadata: meta,
	})
	return &MintedGatewayToken{ID: row.ID, GatewayID: in.GatewayID, Token: token, ExpiresAt: expiresAt}, nil
}

// RevokeEnrollmentToken revokes an unused token.
func (s *GatewayService) RevokeEnrollmentToken(ctx context.Context, id uuid.UUID, by string) error {
	tok, err := s.store.GetEnrollmentToken(ctx, id)
	if err != nil {
		return err
	}
	if err := s.store.RevokeEnrollmentToken(ctx, id, by, s.now().UTC()); err != nil {
		return err
	}
	s.appendAudit(ctx, &storage.AuditEvent{
		Actor: auditActor(ctx, by), Action: "gateway.enrollment_token.revoke",
		Resource: gatewayActor(tok.GatewayID), Status: storage.AuditStatusSuccess,
		Metadata: map[string]any{"gateway_id": tok.GatewayID.String(), "enrollment_token_id": id.String()},
	})
	return nil
}

// Revoke revokes a Gateway and its unused tokens, moves its leased
// observation tasks back to queued (their attempts closed, so a late
// result is refused), then deletes the auth cache entry so the next call
// is refused.
func (s *GatewayService) Revoke(ctx context.Context, id uuid.UUID, by, reason string) (*storage.Gateway, error) {
	// First tombstone write before the commit; ensureRevoked confirms it
	// after (skills#104).
	_ = s.cache.markRevoked(ctx, id, tombstoneRevoked)
	out, err := s.store.Revoke(ctx, id, by, s.now().UTC())
	if errors.Is(err, storage.ErrGatewayAlreadyRevoked) {
		// A retry after ErrCredentialCacheUnconfirmed lands here: confirm
		// the tombstone again before answering.
		if cacheErr := s.cache.ensureRevoked(ctx, id, tombstoneRevoked, finalState(tombstoneRevoked)); cacheErr != nil {
			return nil, cacheErr
		}
		return nil, err
	}
	if err != nil {
		return nil, err
	}
	cacheErr := s.cache.ensureRevoked(ctx, id, tombstoneRevoked, finalState(tombstoneRevoked))
	meta := map[string]any{
		"gateway_id": id.String(), "enrollment_tokens_revoked": out.TokensRevoked,
		"tasks_requeued": out.TasksRequeued, "snapshots_deleted": out.SnapshotsDeleted,
	}
	if reason != "" {
		meta["reason"] = reason
	}
	s.appendAudit(ctx, &storage.AuditEvent{
		Actor: auditActor(ctx, by), Action: "gateway.revoke",
		Resource: gatewayActor(id), Status: storage.AuditStatusSuccess, Metadata: meta,
	})
	if cacheErr != nil {
		s.auditCacheUnconfirmed(ctx, id, by, "gateway.revoke.cache_unconfirmed")
		return nil, cacheErr
	}
	return s.store.Get(ctx, id)
}

// auditCacheUnconfirmed records a revoke, disable or enable whose cache
// update could not be confirmed yet (ErrCredentialCacheUnconfirmed).
func (s *GatewayService) auditCacheUnconfirmed(ctx context.Context, id uuid.UUID, by, action string) {
	s.appendAudit(ctx, &storage.AuditEvent{
		Actor: auditActor(ctx, by), Action: action, Resource: gatewayActor(id), Status: storage.AuditStatusFailure,
		Metadata: map[string]any{"gateway_id": id.String(), "error_kind": "cache_unconfirmed"},
	})
}

// SetEnabled disables or re-enables a Gateway (design section 9,
// gateway.revoke). Disabling refuses the Gateway's next call with 401,
// like revoke, and moves its leased observation tasks back to queued;
// unlike revoke it can be undone and keeps the credential. The auth
// cache entry is dropped either way.
func (s *GatewayService) SetEnabled(ctx context.Context, id uuid.UUID, enabled bool, by string) (*storage.Gateway, error) {
	if !enabled {
		// Tombstone first, like a revoke (skills#104). It never replaces
		// a "revoked" one.
		_ = s.cache.markRevoked(ctx, id, tombstoneDisabled)
	}
	changed, out, err := s.store.SetEnabled(ctx, id, enabled, s.now().UTC())
	if err != nil {
		return nil, err
	}
	var cacheErr error
	if enabled {
		// Lifts only a "disabled" tombstone, so this never lifts a revoke.
		cacheErr = s.cache.ensureCleared(ctx, id, s.cacheStateInDB(id))
	} else {
		cacheErr = s.cache.ensureRevoked(ctx, id, tombstoneDisabled, s.cacheStateInDB(id))
	}
	if changed {
		action := "gateway.enable"
		meta := map[string]any{"gateway_id": id.String()}
		if !enabled {
			action = "gateway.disable"
			meta["tasks_requeued"] = out.TasksRequeued
		}
		s.appendAudit(ctx, &storage.AuditEvent{
			Actor: auditActor(ctx, by), Action: action,
			Resource: gatewayActor(id), Status: storage.AuditStatusSuccess, Metadata: meta,
		})
	}
	if cacheErr != nil {
		action := "gateway.disable.cache_unconfirmed"
		if enabled {
			action = "gateway.enable.cache_unconfirmed"
		}
		s.auditCacheUnconfirmed(ctx, id, by, action)
		return nil, cacheErr
	}
	return s.store.Get(ctx, id)
}

// cacheStateInDB is the cache's read of the Gateway row: a "revoked" or
// "disabled" tombstone for those two statuses, none for any other. A
// pending Gateway gets none: it has no credential to cache yet, and a
// tombstone left after it was enabled would refuse it right after it
// enrolls (api#306).
func (s *GatewayService) cacheStateInDB(id uuid.UUID) cacheState {
	return func(ctx context.Context) (string, error) {
		status, _, err := s.store.GetAuth(ctx, id)
		if err != nil {
			return "", err
		}
		switch storage.GatewayStatus(status) {
		case storage.GatewayStatusRevoked:
			return tombstoneRevoked, nil
		case storage.GatewayStatusDisabled:
			return tombstoneDisabled, nil
		}
		return "", nil
	}
}

// ---- E1 enroll ---------------------------------------------------------

// GatewayEnrollInput is the E1 body plus what the handler knows about the
// transport.
type GatewayEnrollInput struct {
	Token       string
	ClusterName string
	// Insecure is true when the request arrived over plain http in a
	// production deployment. Enrollment is refused (ADR 0001 section 11).
	Insecure bool
}

// EnrolledGateway holds the gateway secret, returned exactly once.
type EnrolledGateway struct {
	GatewayID                uuid.UUID
	Secret                   string
	HeartbeatIntervalSeconds int
	ClaimPollSeconds         int
}

// Enroll exchanges a one-time token for the Gateway's secret. Scope comes
// from the pre-created gateways row, never from the body.
func (s *GatewayService) Enroll(ctx context.Context, in GatewayEnrollInput) (*EnrolledGateway, error) {
	res, tokenID, err := s.enroll(ctx, in)
	if err != nil {
		if reason, ok := gatewayEnrollRejectReason(err); ok && s.claimRejectSlot(ctx, cacheKindGatewayEnrollRej, "enroll", reason) {
			meta := map[string]any{"reason": reason, "rollup_window_seconds": int(rejectAuditWindow / time.Second)}
			if tokenID != uuid.Nil {
				meta["enrollment_token_id"] = tokenID.String()
			}
			s.appendAudit(ctx, &storage.AuditEvent{
				Actor: "gateway:enroll", Action: "gateway.enroll", Resource: "gateway_enrollment_token",
				Status: storage.AuditStatusDenied, Metadata: meta,
			})
		}
		return nil, err
	}
	meta := map[string]any{"gateway_id": res.GatewayID.String(), "enrollment_token_id": tokenID.String()}
	if in.ClusterName != "" && gatewayClusterNameRe.MatchString(in.ClusterName) {
		meta["cluster_name"] = in.ClusterName
	}
	s.appendAudit(ctx, &storage.AuditEvent{
		Actor: gatewayActor(res.GatewayID), Action: "gateway.enroll",
		Resource: gatewayActor(res.GatewayID), Status: storage.AuditStatusSuccess, Metadata: meta,
	})
	return res, nil
}

func gatewayEnrollRejectReason(err error) (string, bool) {
	switch {
	case errors.Is(err, ErrGatewayEnrollmentTokenInvalid):
		return "invalid", true
	case errors.Is(err, ErrGatewayEnrollmentTokenExpired):
		return "expired", true
	case errors.Is(err, ErrGatewayEnrollmentTokenConsumed):
		return "consumed", true
	case errors.Is(err, ErrGatewayEnrollmentTokenRevoked):
		return "revoked", true
	case errors.Is(err, ErrGatewayAlreadyEnrolled):
		return "already_enrolled", true
	case errors.Is(err, ErrGatewayClusterMismatch):
		return "cluster_name_mismatch", true
	case errors.Is(err, ErrGatewayInsecureTransport):
		return "insecure_transport", true
	}
	return "", false
}

func (s *GatewayService) enroll(ctx context.Context, in GatewayEnrollInput) (*EnrolledGateway, uuid.UUID, error) {
	if in.Insecure {
		return nil, uuid.Nil, ErrGatewayInsecureTransport
	}
	if in.Token == "" || len(in.Token) > 256 {
		return nil, uuid.Nil, ErrGatewayEnrollmentTokenInvalid
	}
	if in.ClusterName != "" && !gatewayClusterNameRe.MatchString(in.ClusterName) {
		return nil, uuid.Nil, gatewayInvalid("cluster_name")
	}
	hash := sha256.Sum256([]byte(in.Token))
	tok, err := s.store.GetEnrollmentTokenByHash(ctx, hash[:])
	if err != nil {
		if errors.Is(err, storage.ErrGatewayEnrollmentTokenNotFound) {
			return nil, uuid.Nil, ErrGatewayEnrollmentTokenInvalid
		}
		return nil, uuid.Nil, err
	}
	now := s.now().UTC()
	// Revoked and consumed are terminal and told apart from expiry, as
	// for agent tokens.
	switch {
	case tok.RevokedAt != nil:
		return nil, tok.ID, ErrGatewayEnrollmentTokenRevoked
	case tok.ConsumedAt != nil:
		return nil, tok.ID, ErrGatewayEnrollmentTokenConsumed
	case !tok.ExpiresAt.After(now):
		return nil, tok.ID, ErrGatewayEnrollmentTokenExpired
	}
	if tok.ExpectedClusterName != "" && tok.ExpectedClusterName != in.ClusterName {
		return nil, tok.ID, ErrGatewayClusterMismatch
	}

	raw, err := randomBytes(32)
	if err != nil {
		return nil, tok.ID, fmt.Errorf("gateways: random secret: %w", err)
	}
	secret := base64.RawURLEncoding.EncodeToString(raw)
	secretHash := sha256.Sum256([]byte(secret))
	gatewayID, err := s.store.ConsumeTokenAndEnroll(ctx, tok.ID, now, secretHash[:])
	switch {
	case errors.Is(err, storage.ErrGatewayAlreadyEnrolled):
		return nil, tok.ID, ErrGatewayAlreadyEnrolled
	case errors.Is(err, storage.ErrGatewayEnrollmentTokenNotFound):
		return nil, tok.ID, s.unconsumableTokenErr(ctx, tok.ID, now)
	case err != nil:
		return nil, tok.ID, err
	}
	s.invalidateSecretHashCache(ctx, gatewayID)
	return &EnrolledGateway{
		GatewayID: gatewayID, Secret: secret,
		HeartbeatIntervalSeconds: gatewayHeartbeatIntervalSec, ClaimPollSeconds: gatewayClaimPollSec,
	}, tok.ID, nil
}

// unconsumableTokenErr names why the transactional consume matched no
// row after the pre-checks passed: a revoke or expiry that landed in
// between, or a lost race (consumed).
func (s *GatewayService) unconsumableTokenErr(ctx context.Context, id uuid.UUID, now time.Time) error {
	tok, err := s.store.GetEnrollmentToken(ctx, id)
	switch {
	case err != nil:
		return ErrGatewayEnrollmentTokenInvalid
	case tok.RevokedAt != nil:
		return ErrGatewayEnrollmentTokenRevoked
	case !tok.ExpiresAt.After(now) && tok.ConsumedAt == nil:
		return ErrGatewayEnrollmentTokenExpired
	default:
		return ErrGatewayEnrollmentTokenConsumed
	}
}

// ---- authentication ----------------------------------------------------

type cachedGatewayHash struct {
	Status string `json:"status"`
	Hash   []byte `json:"hash"`
}

// Authenticate checks X-Gateway-Secret for gateway id. Unknown Gateway,
// a Gateway that is not active or stale, and a wrong secret all fail;
// the caller answers a generic 401 and the reason goes to the audit log,
// rolled up per (id, reason).
func (s *GatewayService) Authenticate(ctx context.Context, id uuid.UUID, secret string) error {
	r := s.cache.read(ctx, id)
	if r.revoked != "" {
		s.auditAuthRejected(ctx, id, "status_"+r.revoked)
		return storage.ErrUnauthorized
	}
	if r.missing {
		s.auditAuthRejected(ctx, id, "unknown_gateway")
		return storage.ErrNotFound
	}
	var cached cachedGatewayHash
	if !r.hit || json.Unmarshal(r.entry, &cached) != nil {
		status, hash, err := s.store.GetAuth(ctx, id)
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				s.cache.markMissing(ctx, id)
				s.auditAuthRejected(ctx, id, "unknown_gateway")
			}
			return err
		}
		cached = cachedGatewayHash{Status: string(status), Hash: hash}
		s.fillSecretHashCache(ctx, id, cached)
	}
	if !storage.GatewayStatus(cached.Status).Live() {
		s.auditAuthRejected(ctx, id, "status_"+cached.Status)
		return storage.ErrUnauthorized
	}
	if len(cached.Hash) == 0 {
		s.auditAuthRejected(ctx, id, "no_credential")
		return storage.ErrUnauthorized
	}
	presented := sha256.Sum256([]byte(secret))
	if subtle.ConstantTimeCompare(presented[:], cached.Hash) != 1 {
		s.auditAuthRejected(ctx, id, "bad_secret")
		return storage.ErrUnauthorized
	}
	return nil
}

func (s *GatewayService) auditAuthRejected(ctx context.Context, id uuid.UUID, reason string) {
	subject := id.String()
	if reason == "unknown_gateway" {
		subject = "unknown" // caller-chosen ids share one bucket
	}
	if !s.claimRejectSlot(ctx, cacheKindGatewayAuthReject, subject, reason) {
		return
	}
	s.appendAudit(ctx, &storage.AuditEvent{
		Actor: gatewayActor(id), Action: "gateway.auth.rejected", Resource: gatewayActor(id),
		Status:   storage.AuditStatusDenied,
		Metadata: map[string]any{"reason": reason, "rollup_window_seconds": int(rejectAuditWindow / time.Second)},
	})
}

// claimRejectSlot is the agent rollup (claimRejectAuditSlot) under the
// Gateway's own key kinds: true for the first (subject, reason) per
// window, and always true without Redis.
func (s *GatewayService) claimRejectSlot(ctx context.Context, kind, subject, reason string) bool {
	if s.rdb == nil {
		return true
	}
	cctx, cancel := withCacheDeadline(ctx)
	defer cancel()
	ok, err := s.rdb.Raw().SetNX(cctx, s.rdb.Key(kind, subject+":"+reason), "1", rejectAuditWindow).Result()
	_ = countTimeout(err)
	if err != nil {
		return true
	}
	return ok
}

// fillSecretHashCache writes the entry unless the Gateway carries a
// revocation tombstone, then re-reads the row and drops the entry if it
// changed, so a revoke that committed between the read and the write
// never leaves a live entry behind (same as agents, API-S-21).
func (s *GatewayService) fillSecretHashCache(ctx context.Context, id uuid.UUID, c cachedGatewayHash) {
	raw, err := json.Marshal(c)
	if err != nil {
		return
	}
	s.cache.fill(ctx, id, raw, func() bool {
		status, hash, err := s.store.GetAuth(ctx, id)
		return err == nil && string(status) == c.Status && bytes.Equal(hash, c.Hash)
	})
}

func (s *GatewayService) invalidateSecretHashCache(ctx context.Context, id uuid.UUID) {
	s.cache.invalidate(ctx, id)
}

// ---- E2 heartbeat ------------------------------------------------------

// GatewayHeartbeatResult is the E2 200 body.
type GatewayHeartbeatResult struct {
	ServerTime           time.Time
	NextHeartbeatSeconds int
	ClaimPollSeconds     int
	ContractVersion      string
	CatalogVersion       string
	// Contract 2 only (api#308). Discovery is nil when the answer is
	// contract 1. SendBoundTargets is true when the bound target version
	// differs from the one the request carried.
	Discovery        *storage.GatewayDiscoveryHeartbeat
	SendBoundTargets bool
}

// Heartbeat records one replica's heartbeat for an authenticated Gateway.
func (s *GatewayService) Heartbeat(ctx context.Context, gatewayID uuid.UUID, in GatewayHeartbeatInput) (*GatewayHeartbeatResult, error) {
	replicaID, err := in.validate()
	if err != nil {
		return nil, err
	}
	connectors := in.health()
	answer2 := in.listsContract(gatewayContractV2)
	now := s.now().UTC()
	hb := storage.GatewayHeartbeat{
		GatewayID: gatewayID, ReplicaID: replicaID, GatewayVersion: in.GatewayVersion,
		ContractVersions: in.ContractVersions, Status: in.Status, InFlight: in.InFlight,
		CatalogVersion: in.CatalogVersion, Connectors: connectors,
		AnswerContract2: answer2, Contract2: in.contract2Shaped(), LeaseTTL: s.discoveryLeaseTTL,
	}
	if in.Transport != nil {
		hb.TransportTLSVersion, hb.TransportKeyExchange = storage.NormalizeTransport(in.Transport.TLSVersion, in.Transport.KeyExchange)
	}
	out, err := s.store.RecordHeartbeat(ctx, hb, now, now.Add(-GatewayReplicaWindow))
	switch {
	case errors.Is(err, storage.ErrGatewayReplicaLimit):
		if s.claimRejectSlot(ctx, cacheKindGatewayReplicaLimt, gatewayID.String(), "replica_limit") {
			s.appendAudit(ctx, &storage.AuditEvent{
				Actor: gatewayActor(gatewayID), Action: "gateway.replica_limit", Resource: gatewayActor(gatewayID),
				Status: storage.AuditStatusDenied,
				Metadata: map[string]any{
					"gateway_id": gatewayID.String(), "replica_id": replicaID.String(),
					"max_replicas": out.MaxReplicas, "rollup_window_seconds": int(rejectAuditWindow / time.Second),
				},
			})
		}
		return nil, ErrGatewayReplicaLimit
	case errors.Is(err, storage.ErrGatewayNotLive):
		s.invalidateSecretHashCache(ctx, gatewayID)
		return nil, ErrGatewayRevoked
	case err != nil:
		return nil, err
	}
	s.auditOverPrivilegedLatch(ctx, gatewayID, replicaID, out.OverPrivileged)
	if hb.TransportKeyExchange != "" && storage.IsTransportDowngrade(out.PrevTransportKeyExchange, hb.TransportKeyExchange) {
		// api#359: a replica that had negotiated a post-quantum group
		// now reports a classical one. Display only, never a refusal.
		s.appendAudit(ctx, &storage.AuditEvent{
			Actor: gatewayActor(gatewayID), Action: "gateway.transport.downgraded", Resource: gatewayActor(gatewayID),
			Status: storage.AuditStatusFailure,
			Metadata: map[string]any{
				"gateway_id": gatewayID.String(), "replica_id": replicaID.String(),
				"tls_version": hb.TransportTLSVersion, "key_exchange": hb.TransportKeyExchange,
				"previous_key_exchange": out.PrevTransportKeyExchange,
			},
		})
	}
	if in.Status == "over_privileged" && out.PrevReplicaStatus != "over_privileged" {
		s.appendAudit(ctx, &storage.AuditEvent{
			Actor: gatewayActor(gatewayID), Action: "gateway.over_privileged", Resource: gatewayActor(gatewayID),
			Status:   storage.AuditStatusFailure,
			Metadata: map[string]any{"gateway_id": gatewayID.String(), "replica_id": replicaID.String()},
		})
	}
	res := &GatewayHeartbeatResult{
		ServerTime: now, NextHeartbeatSeconds: gatewayHeartbeatIntervalSec, ClaimPollSeconds: gatewayClaimPollSec,
		ContractVersion: gatewayContractVersion, CatalogVersion: out.CatalogVersion,
	}
	if answer2 && out.Discovery != nil {
		res.ContractVersion = gatewayContractV2
		res.Discovery = out.Discovery
		sent := ""
		if in.BoundTargetsVersion != nil {
			sent = *in.BoundTargetsVersion
		}
		res.SendBoundTargets = out.Discovery.BoundTargetsVersion != sent
		s.auditDiscoveryHeartbeat(ctx, gatewayID, replicaID, out.Discovery)
	}
	return res, nil
}

// ---- E3 catalog --------------------------------------------------------

// GatewayCatalogResult is the E3 200 body.
type GatewayCatalogResult struct {
	Accepted       int
	TargetsStale   int
	CatalogVersion string
}

// PutCatalog replaces the Gateway's advertised catalog. It never creates
// a binding or approves a connector.
func (s *GatewayService) PutCatalog(ctx context.Context, gatewayID uuid.UUID, conns []GatewayCatalogConnector) (*GatewayCatalogResult, error) {
	norm, err := normalizeCatalog(conns)
	if err != nil {
		return nil, err
	}
	digest, err := catalogDigest(norm)
	if err != nil {
		return nil, fmt.Errorf("gateways: catalog digest: %w", err)
	}
	out, err := s.store.ReplaceCatalog(ctx, gatewayID, norm, digest, s.now().UTC())
	if errors.Is(err, storage.ErrGatewayNotLive) {
		s.invalidateSecretHashCache(ctx, gatewayID)
		return nil, ErrGatewayRevoked
	}
	if err != nil {
		return nil, err
	}
	actor := gatewayActor(gatewayID)
	if out.Changed {
		s.appendAudit(ctx, &storage.AuditEvent{
			Actor: actor, Action: "gateway.catalog.updated", Resource: actor, Status: storage.AuditStatusSuccess,
			Metadata: map[string]any{
				"gateway_id": gatewayID.String(), "catalog_version": digest, "connector_count": out.Accepted,
				"target_count": out.Targets, "targets_stale": out.TargetsStale, "connectors_missing": len(out.Missing),
			},
		})
	}
	for _, c := range out.Missing {
		s.appendAudit(ctx, &storage.AuditEvent{
			Actor: actor, Action: "gateway.connector.missing", Resource: actor, Status: storage.AuditStatusSuccess,
			Metadata: map[string]any{"gateway_id": gatewayID.String(), "connector_id": c.ID.String(), "kind": c.Kind},
		})
	}
	for _, c := range out.Reset {
		s.appendAudit(ctx, &storage.AuditEvent{
			Actor: actor, Action: "gateway.connector.approval_reset", Resource: actor, Status: storage.AuditStatusSuccess,
			Metadata: map[string]any{"gateway_id": gatewayID.String(), "connector_id": c.ID.String(), "kind": c.Kind},
		})
	}
	// A recreated Application under a pinned static target (api#312):
	// the target's bindings are suspended from this commit on. Ids and
	// the two digests only; the digest is one-way and scoped to the
	// connector, so it names no Application.
	for _, ch := range out.IdentityChanged {
		s.appendAudit(ctx, &storage.AuditEvent{
			Actor: actor, Action: "gateway.target.identity_changed", Resource: actor, Status: storage.AuditStatusFailure,
			Metadata: map[string]any{
				"gateway_id": gatewayID.String(), "connector_id": ch.ConnectorID.String(), "argocd_target_id": ch.TargetID,
				"identity_digest_before": ch.Old, "identity_digest_after": ch.New, "bindings_suspended": ch.Bindings,
				"trigger": storage.GatewayIdentityTriggerCatalog,
			},
		})
	}
	return &GatewayCatalogResult{Accepted: out.Accepted, TargetsStale: out.TargetsStale, CatalogVersion: digest}, nil
}

// ---- admin reads -------------------------------------------------------

// GatewayDetail is one Gateway with its replicas, connectors, bindings
// and tokens (metadata only).
type GatewayDetail struct {
	Gateway    *storage.Gateway
	Replicas   []*storage.GatewayReplica
	Connectors []*storage.GatewayConnector
	Bindings   []*storage.GatewayBinding
	Tokens     []*storage.GatewayEnrollmentToken
}

// List returns every Gateway with the replicas seen in the window.
func (s *GatewayService) List(ctx context.Context) ([]*storage.Gateway, error) {
	return s.store.List(ctx, s.now().UTC().Add(-GatewayReplicaWindow))
}

// ConnectorSummaries returns every Gateway's connectors as kind, status
// and target count, keyed by Gateway id, for the list.
func (s *GatewayService) ConnectorSummaries(ctx context.Context) (map[uuid.UUID][]*storage.GatewayConnectorSummary, error) {
	cs, err := s.store.ListConnectorSummaries(ctx)
	if err != nil {
		return nil, err
	}
	out := map[uuid.UUID][]*storage.GatewayConnectorSummary{}
	for _, c := range cs {
		out[c.GatewayID] = append(out[c.GatewayID], c)
	}
	return out, nil
}

// Get returns one Gateway's detail. The Gateway carries the same replica
// rollup (replicas_seen, over_privileged) as List.
func (s *GatewayService) Get(ctx context.Context, id uuid.UUID) (*GatewayDetail, error) {
	g, err := s.store.GetView(ctx, id, s.now().UTC().Add(-GatewayReplicaWindow))
	if err != nil {
		return nil, err
	}
	d := &GatewayDetail{Gateway: g}
	if d.Replicas, err = s.store.ListReplicas(ctx, id); err != nil {
		return nil, err
	}
	if d.Connectors, err = s.store.ListConnectors(ctx, id); err != nil {
		return nil, err
	}
	if d.Bindings, err = s.store.ListBindings(ctx, &id); err != nil {
		return nil, err
	}
	if d.Tokens, err = s.store.ListEnrollmentTokens(ctx, id); err != nil {
		return nil, err
	}
	return d, nil
}

// ---- connectors and bindings -------------------------------------------

// ConfirmTargetIdentity is the platform-admin re-confirm (api#312): the
// identity the Gateway now advertises for an identity_changed Argo CD
// target becomes its pin, and every binding on the target resumes. The
// integrator confirms the new object on their side first (a settings
// uid or a new target id); this is the control-plane half.
func (s *GatewayService) ConfirmTargetIdentity(ctx context.Context, gatewayID, connectorID uuid.UUID, targetID, by string) (*storage.GatewayConnector, error) {
	if !ValidGatewayLocalID(targetID) {
		return nil, storage.ErrGatewayTargetNotFound
	}
	ch, c, err := s.store.ConfirmTargetIdentity(ctx, gatewayID, connectorID, targetID)
	if err != nil {
		return nil, err
	}
	s.appendAudit(ctx, &storage.AuditEvent{
		Actor: auditActor(ctx, by), Action: "gateway.target.identity_confirmed", Resource: gatewayActor(gatewayID),
		Status: storage.AuditStatusSuccess,
		Metadata: map[string]any{
			"gateway_id": gatewayID.String(), "connector_id": ch.ConnectorID.String(), "argocd_target_id": ch.TargetID,
			"identity_digest_before": ch.Old, "identity_digest_after": ch.New, "bindings_resumed": ch.Bindings,
		},
	})
	return c, nil
}

// CreateBindingInput is the admin bind body. Release 1 binds one Argo CD
// target (gateway#12).
type CreateBindingInput struct {
	GatewayID            uuid.UUID
	EnvironmentID        uuid.UUID
	ProjectID            *uuid.UUID
	SecretID             *uuid.UUID
	ProviderConnectionID *uuid.UUID
	SecretRef            string
	ArgoCDConnectorID    uuid.UUID
	ArgoCDTargetID       string
	ObservationTimeoutS  int
	CreatedBy            string
	// Caller is the caller's gateway.bind scope (api#308).
	Caller BindCaller
}

// bindingInvalid names the rule a bind broke, as a closed code.
func bindingInvalid(code string) error { return fmt.Errorf("%w: %s", ErrGatewayBindingInvalid, code) }

// BindingErrorCode returns the closed code of a binding error.
func BindingErrorCode(err error) string {
	if !errors.Is(err, ErrGatewayBindingInvalid) {
		return ""
	}
	msg := err.Error()
	const prefix = "services: gateway binding invalid: "
	if len(msg) > len(prefix) {
		return msg[len(prefix):]
	}
	return "invalid_binding"
}

// gatewayMaxBoundTargets is the bound target cap per Gateway (E-4).
const gatewayMaxBoundTargets = 4096

// CreateBinding binds an Argo CD target of a Gateway, static or
// discovered, to a secret scope in an environment (discovery-contract.md
// section 8.4). The rules, in order; the first failure answers:
//
//  1. the target exists and the caller can see it (a team-scoped caller
//     sees discovered targets on approved connectors whose AppProject
//     maps to one of its teams, nothing else): 404 target_not_found;
//  2. a discovered target is present: 409 target_missing (static
//     targets keep target_stale and target_identity_changed);
//  3. the environment's project belongs to one of a team-scoped
//     caller's teams: 404 environment_not_found;
//  4. a caller without global gateway.bind binds only into type dev,
//     staging or uat with kind non_prod: 403
//     production_binding_platform_only (D1, S-9);
//  5. a discovered target's AppProject maps to a team covering the
//     binding project's team, for every caller (S-8): 403
//     target_team_mismatch;
//  6. the connector is approved for the digest the replicas report:
//     409 connector_not_approved;
//  7. fewer than 4096 bound targets on the Gateway: 409
//     gateway_bound_target_limit;
//  8. the Release 1 checks (environment in the Gateway's environment,
//     secret in the project, binding_exists).
func (s *GatewayService) CreateBinding(ctx context.Context, in CreateBindingInput) (*storage.GatewayBinding, error) {
	if in.ObservationTimeoutS == 0 {
		in.ObservationTimeoutS = 1800
	}
	if in.ObservationTimeoutS < 60 || in.ObservationTimeoutS > 86400 {
		return nil, bindingInvalid("observation_timeout_out_of_range")
	}
	if !ValidGatewayLocalID(in.ArgoCDTargetID) {
		return nil, bindingInvalid("target_id_invalid")
	}
	scopeSecret := in.SecretID != nil
	scopeConn := in.ProviderConnectionID != nil || in.SecretRef != ""
	if scopeSecret == scopeConn {
		return nil, bindingInvalid("secret_scope_required")
	}
	if scopeConn && (in.ProviderConnectionID == nil || !validSecretRef(in.SecretRef)) {
		return nil, bindingInvalid("secret_scope_required")
	}
	caller := in.Caller
	g, err := s.store.Get(ctx, in.GatewayID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, bindingInvalid("gateway_not_found")
		}
		return nil, err
	}
	if g.Status == storage.GatewayStatusRevoked {
		return nil, bindingInvalid("gateway_revoked")
	}
	conn, err := s.store.GetConnector(ctx, in.ArgoCDConnectorID)
	switch {
	case errors.Is(err, storage.ErrNotFound) || (err == nil && conn.GatewayID != in.GatewayID):
		if !caller.Global {
			return nil, bindingInvalid("target_not_found")
		}
		return nil, bindingInvalid("connector_not_found")
	case err != nil:
		return nil, err
	}
	disc, err := s.store.GetDiscoveredTarget(ctx, conn.ID, in.ArgoCDTargetID)
	if errors.Is(err, storage.ErrNotFound) {
		disc = nil
	} else if err != nil {
		return nil, err
	}
	// Rule 1: visibility.
	if !caller.Global && (disc == nil || conn.Status != storage.GatewayConnectorApproved || !caller.seesAnyOf(disc.Teams)) {
		return nil, bindingInvalid("target_not_found")
	}
	if conn.Kind != GatewayKindArgoCD {
		return nil, bindingInvalid("connector_kind_not_supported")
	}
	// Rule 2.
	if disc != nil {
		if disc.Status != "present" {
			return nil, bindingInvalid("target_missing")
		}
	} else {
		t, ok := conn.Target(in.ArgoCDTargetID)
		switch {
		case !ok:
			return nil, bindingInvalid("target_not_advertised")
		case t.Stale:
			return nil, bindingInvalid("target_stale")
		case t.Suspended():
			return nil, bindingInvalid("target_identity_changed")
		}
	}
	// Rule 3.
	env, err := s.store.EnvironmentBindInfo(ctx, in.EnvironmentID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, bindingInvalid("environment_not_found")
		}
		return nil, err
	}
	if !caller.Global && (env.ProjectTeamID == nil || !caller.hasTeam(*env.ProjectTeamID)) {
		return nil, bindingInvalid("environment_not_found")
	}
	projectID := env.ProjectID
	if in.ProjectID != nil && *in.ProjectID != projectID {
		return nil, bindingInvalid("environment_not_in_project")
	}
	// Rule 4: production is platform-only.
	if !caller.Global && !teamBindableEnvironment(env.Type, env.Kind) {
		return nil, bindingInvalid("production_binding_platform_only")
	}
	// Rule 5: the team relation, for platform admins too.
	if disc != nil {
		covered := false
		if env.ProjectTeamID != nil && len(disc.Teams) > 0 {
			if covered, err = s.store.TeamCoveredByAny(ctx, disc.Teams, *env.ProjectTeamID); err != nil {
				return nil, err
			}
		}
		if !covered {
			return nil, bindingInvalid("target_team_mismatch")
		}
	}
	// Rule 6: approved for the scope the replicas report now.
	if conn.Status != storage.GatewayConnectorApproved {
		return nil, bindingInvalid("connector_not_approved")
	}
	scope, err := s.store.ConnectorScope(ctx, in.GatewayID, conn.Name, s.now().UTC().Add(-GatewayReplicaWindow))
	if err != nil {
		return nil, err
	}
	if scope.Mismatch || (scope.ReportedDigest != "" && scope.ReportedDigest != conn.ApprovedScopeDigest) {
		return nil, bindingInvalid("connector_not_approved")
	}
	// Rule 7.
	if n, err := s.store.CountBoundTargets(ctx, in.GatewayID); err != nil {
		return nil, err
	} else if n >= gatewayMaxBoundTargets {
		bound, err := s.store.TargetBound(ctx, conn.ID, in.ArgoCDTargetID)
		if err != nil {
			return nil, err
		}
		if !bound {
			return nil, bindingInvalid("gateway_bound_target_limit")
		}
	}
	// Rule 8: Release 1 checks.
	if g.EnvironmentID != nil && *g.EnvironmentID != in.EnvironmentID {
		return nil, bindingInvalid("environment_outside_gateway")
	}
	if scopeSecret {
		ok, err := s.store.SecretBoundToProject(ctx, *in.SecretID, projectID)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, bindingInvalid("secret_not_in_project")
		}
	} else {
		// A team-scoped caller may name only a connection bound to the
		// environment, so the answer never says which ids exist.
		var ok bool
		if caller.Global {
			ok, err = s.store.ProviderConnectionExists(ctx, *in.ProviderConnectionID)
		} else {
			ok, err = s.store.ProviderConnectionBound(ctx, *in.ProviderConnectionID, projectID, in.EnvironmentID)
		}
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, bindingInvalid("provider_connection_not_found")
		}
	}

	connID := conn.ID
	source := storage.GatewayTargetSourceStatic
	if disc != nil {
		source = storage.GatewayTargetSourceDiscovered
	}
	b := &storage.GatewayBinding{
		GatewayID: in.GatewayID, EnvironmentID: in.EnvironmentID, ProjectID: projectID,
		SecretID: in.SecretID, ProviderConnectionID: in.ProviderConnectionID, SecretRef: in.SecretRef,
		ExpectedStages:    []string{"argocd_context"},
		ArgoCDConnectorID: &connID, ArgoCDTargetID: in.ArgoCDTargetID,
		ObservationTimeoutS: in.ObservationTimeoutS, CreatedBy: in.CreatedBy, TargetSource: source,
	}
	if err := s.store.CreateBinding(ctx, b); err != nil {
		switch {
		case errors.Is(err, storage.ErrGatewayBindingExists):
			return nil, bindingInvalid("binding_exists")
		case errors.Is(err, storage.ErrGatewayBindingReferenceNotFound):
			return nil, bindingInvalid("reference_not_found")
		}
		return nil, err
	}
	b.Enabled = true
	permScope := "global"
	if !caller.Global {
		permScope = "team"
	}
	meta := map[string]any{
		"binding_id": b.ID.String(), "gateway_id": b.GatewayID.String(),
		"environment_id": b.EnvironmentID.String(), "project_id": projectID.String(),
		"argocd_connector_id": connID.String(), "argocd_target_id": b.ArgoCDTargetID,
		"expected_stages": b.ExpectedStages, "observation_timeout_seconds": b.ObservationTimeoutS,
		"target_source": source, "permission_scope": permScope,
	}
	if b.SecretID != nil {
		meta["secret_id"] = b.SecretID.String()
	} else {
		meta["provider_connection_id"] = b.ProviderConnectionID.String()
	}
	s.appendAudit(ctx, &storage.AuditEvent{
		Actor: auditActor(ctx, in.CreatedBy), Action: "gateway.binding.create", Resource: gatewayActor(b.GatewayID),
		Status: storage.AuditStatusSuccess, Metadata: meta,
	})
	return b, nil
}

// teamBindableEnvironment is bind rule 4 as an allowlist (D1, S-9): a
// team-scoped caller binds only into type dev, staging or uat with kind
// non_prod, so a new type or kind stays platform-only until it is
// listed here.
func teamBindableEnvironment(envType, kind string) bool {
	return kind == "non_prod" && slices.Contains([]string{"dev", "staging", "uat"}, envType)
}

// teamMayUnbind reports whether a team-scoped caller can see a binding:
// a discovered target it can see, in a project of one of its teams.
func (s *GatewayService) teamMayUnbind(ctx context.Context, b *storage.GatewayBinding, caller BindCaller) (bool, error) {
	if b.TargetSource != storage.GatewayTargetSourceDiscovered || b.ArgoCDConnectorID == nil {
		return false, nil
	}
	conn, err := s.store.GetConnector(ctx, *b.ArgoCDConnectorID)
	if err != nil {
		return false, err
	}
	disc, err := s.store.GetDiscoveredTarget(ctx, conn.ID, b.ArgoCDTargetID)
	if errors.Is(err, storage.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	env, err := s.store.EnvironmentBindInfo(ctx, b.EnvironmentID)
	if err != nil {
		return false, err
	}
	return conn.Status == storage.GatewayConnectorApproved && caller.seesAnyOf(disc.Teams) &&
		env.ProjectTeamID != nil && caller.hasTeam(*env.ProjectTeamID), nil
}

// ListBindings returns live bindings, for one Gateway when set.
func (s *GatewayService) ListBindings(ctx context.Context, gatewayID *uuid.UUID) ([]*storage.GatewayBinding, error) {
	return s.store.ListBindings(ctx, gatewayID)
}

// DeleteBinding soft-deletes a binding and cancels its open
// observation tasks (reason binding_removed).
func (s *GatewayService) DeleteBinding(ctx context.Context, id uuid.UUID, by string, caller BindCaller) error {
	b, err := s.store.GetBinding(ctx, id)
	if err != nil {
		return err
	}
	if !caller.Global {
		// Rules 1 and 3 for a team-scoped caller; anything else is the
		// same 404 as an unknown binding.
		if ok, err := s.teamMayUnbind(ctx, b, caller); err != nil {
			return err
		} else if !ok {
			return storage.ErrNotFound
		}
	}
	cancelled, err := s.store.DeleteBinding(ctx, id, s.now().UTC())
	if err != nil {
		return err
	}
	s.appendAudit(ctx, &storage.AuditEvent{
		Actor: auditActor(ctx, by), Action: "gateway.binding.delete", Resource: gatewayActor(b.GatewayID),
		Status: storage.AuditStatusSuccess,
		Metadata: map[string]any{
			"binding_id": id.String(), "gateway_id": b.GatewayID.String(), "tasks_cancelled": len(cancelled),
		},
	})
	for _, t := range cancelled {
		auditTaskClosed(ctx, s.audit, auditActor(ctx, by), "observation.task.cancelled", t)
	}
	return nil
}
