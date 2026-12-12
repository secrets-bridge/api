package services

// Agent Onboarding MVP api-2 (api#179) — richer heartbeat + admin read
// surface. All metadata-only; no credential material is ever returned.

import (
	"context"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/secrets-bridge/api/pkg/storage"
)

// HeartbeatInput carries the OPTIONAL runtime fields an agent may report on
// heartbeat. Empty fields leave the stored value unchanged. cluster_name /
// provider_connection are identity (fixed at enroll) and are NOT updatable
// here.
type HeartbeatInput struct {
	AgentVersion string
	LastStatus   string
	Capabilities []string
	// Transport is the TLS the agent negotiated with the control plane
	// (api#359). Nil when the heartbeat carried none.
	Transport *TransportInput
}

// TransportInput is a reported TLS version and key-exchange group, as
// sent. RecordHeartbeat normalises it onto the closed sets.
type TransportInput struct {
	TLSVersion  string
	KeyExchange string
}

// RecordHeartbeat authenticates the agent (belt-and-suspenders over the
// AgentAuth middleware) and records the heartbeat plus any reported runtime
// fields. An enrolled agent's first heartbeat flips it active. Revoked
// agents are rejected by Authenticate before any write.
func (s *AgentService) RecordHeartbeat(ctx context.Context, id uuid.UUID, agentSecret string, in HeartbeatInput) error {
	if err := s.Authenticate(ctx, id, agentSecret); err != nil {
		return err
	}
	now := s.now().UTC()

	var ver, st *string
	var caps *[]string
	if in.AgentVersion != "" {
		ver = &in.AgentVersion
	}
	if in.LastStatus != "" {
		st = &in.LastStatus
	}
	if in.Capabilities != nil {
		caps = &in.Capabilities
	}
	if err := s.agents.RecordHeartbeat(ctx, id, now, ver, st, caps); err != nil {
		return err
	}
	if in.Transport != nil {
		s.recordTransport(ctx, id, *in.Transport, now)
	}

	if s.rdb != nil {
		key := s.rdb.Key(cacheKindLastSeen, id.String())
		_, _ = s.rdb.Raw().Set(ctx, key, now.Format(time.RFC3339Nano), s.heartbeatCacheTTL).Result()
	}
	return nil
}

// ListAgents returns the admin projection (onboarding columns + provider
// connection name; never credentials), narrowed by the filter.
func (s *AgentService) ListAgents(ctx context.Context, f storage.AgentAdminFilter) ([]*storage.AgentAdminRow, error) {
	return s.agents.ListAdmin(ctx, f)
}

// GetAgent returns one agent's admin projection. ErrNotFound when missing.
func (s *AgentService) GetAgent(ctx context.Context, id uuid.UUID) (*storage.AgentAdminRow, error) {
	return s.agents.GetAdmin(ctx, id)
}

// recordTransport stores the agent's reported transport. It is
// best-effort: the heartbeat itself is already recorded, and a failure
// here only leaves the console showing the previous report. A change
// from a post-quantum group to a classical one writes one
// agent.transport.downgraded audit row (for example a TLS-intercepting
// proxy put in front of the agent).
func (s *AgentService) recordTransport(ctx context.Context, id uuid.UUID, in TransportInput, at time.Time) {
	tlsVersion, keyExchange := storage.NormalizeTransport(in.TLSVersion, in.KeyExchange)
	before, err := s.agents.RecordTransport(ctx, id, tlsVersion, keyExchange, at)
	if err != nil {
		slog.WarnContext(ctx, "agent transport not recorded", "agent_id", id.String(), "err", err)
		return
	}
	if !storage.IsTransportDowngrade(before, keyExchange) {
		return
	}
	if aerr := s.audit.Append(ctx, &storage.AuditEvent{
		Actor:    "agent:" + id.String(),
		Action:   "agent.transport.downgraded",
		Resource: "agent:" + id.String(),
		Status:   storage.AuditStatusFailure,
		Metadata: map[string]any{
			"agent_id":              id.String(),
			"tls_version":           tlsVersion,
			"key_exchange":          keyExchange,
			"previous_key_exchange": before,
		},
	}); aerr != nil {
		slog.WarnContext(ctx, "audit append failed", "action", "agent.transport.downgraded", "err", aerr)
	}
}
