package services_test

// api#359 (skills#125): an agent heartbeat may report the TLS version and
// key exchange of its connection to the control plane. Stored normalised,
// shown on the admin projection, and a post-quantum to classical change
// writes one agent.transport.downgraded audit row.

import (
	"testing"

	"github.com/google/uuid"

	"github.com/secrets-bridge/api/internal/services"
	"github.com/secrets-bridge/api/pkg/storage"
)

func heartbeatTransport(t *testing.T, h *enrollHarness, id uuid.UUID, token, tlsVersion, keyExchange string) {
	t.Helper()
	in := services.HeartbeatInput{AgentVersion: "v0.3.0"}
	if keyExchange != "" {
		in.Transport = &services.TransportInput{TLSVersion: tlsVersion, KeyExchange: keyExchange}
	}
	if err := h.svc.RecordHeartbeat(t.Context(), id, token, in); err != nil {
		t.Fatalf("RecordHeartbeat: %v", err)
	}
}

func downgradeRows(t *testing.T, h *enrollHarness, id uuid.UUID) []map[string]any {
	t.Helper()
	rows, err := h.pool.Query(t.Context(),
		`SELECT metadata FROM audit_events WHERE action = 'agent.transport.downgraded' AND resource = $1 ORDER BY occurred_at`,
		"agent:"+id.String())
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var m map[string]any
		if err := rows.Scan(&m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

func TestRecordHeartbeat_TransportStoredAndShown(t *testing.T) {
	h := bootstrapEnroll(t, "aws-sm", "active")
	id, token := h.enrollAgent(t, "pq-agent")

	if row, err := h.svc.GetAgent(t.Context(), id); err != nil || row.Transport != nil {
		t.Fatalf("before any report: transport %+v err %v; want none", row.Transport, err)
	}
	heartbeatTransport(t, h, id, token, "1.3", "X25519MLKEM768")
	row, err := h.svc.GetAgent(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if tr := row.Transport; tr == nil || tr.TLSVersion != "1.3" || tr.KeyExchange != "X25519MLKEM768" || tr.ReportedAt.IsZero() {
		t.Fatalf("transport = %+v; want 1.3 X25519MLKEM768 with a time", tr)
	}

	// A heartbeat without transport keeps the last report.
	heartbeatTransport(t, h, id, token, "", "")
	if row, _ = h.svc.GetAgent(t.Context(), id); row.Transport == nil || row.Transport.KeyExchange != "X25519MLKEM768" {
		t.Fatalf("after a heartbeat without transport: %+v; want the last report kept", row.Transport)
	}
}

func TestRecordHeartbeat_TransportOutsideTheClosedSetsIsUnknown(t *testing.T) {
	h := bootstrapEnroll(t, "aws-sm", "active")
	id, token := h.enrollAgent(t, "odd-agent")
	heartbeatTransport(t, h, id, token, "1.4", "<script>alert(1)</script>")
	row, err := h.svc.GetAgent(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if row.Transport == nil || row.Transport.TLSVersion != storage.TransportUnknown || row.Transport.KeyExchange != storage.TransportUnknown {
		t.Fatalf("transport = %+v; want unknown, unknown", row.Transport)
	}
}

func TestRecordHeartbeat_TransportDowngradeAuditedOnce(t *testing.T) {
	h := bootstrapEnroll(t, "aws-sm", "active")
	id, token := h.enrollAgent(t, "dg-agent")

	heartbeatTransport(t, h, id, token, "1.3", "X25519MLKEM768")
	heartbeatTransport(t, h, id, token, "1.3", "X25519MLKEM768")
	if n := len(downgradeRows(t, h, id)); n != 0 {
		t.Fatalf("downgrade rows while post-quantum = %d; want 0", n)
	}
	heartbeatTransport(t, h, id, token, "1.2", "x25519")
	heartbeatTransport(t, h, id, token, "1.2", "x25519")
	rows := downgradeRows(t, h, id)
	if len(rows) != 1 {
		t.Fatalf("downgrade rows = %d; want 1 for one change", len(rows))
	}
	m := rows[0]
	if m["key_exchange"] != "x25519" || m["previous_key_exchange"] != "X25519MLKEM768" || m["tls_version"] != "1.2" || m["agent_id"] != id.String() {
		t.Fatalf("downgrade metadata = %v", m)
	}
	// Back to post-quantum, then classical again: a second change.
	heartbeatTransport(t, h, id, token, "1.3", "X25519MLKEM768")
	heartbeatTransport(t, h, id, token, "1.3", "secp256r1")
	if n := len(downgradeRows(t, h, id)); n != 2 {
		t.Fatalf("downgrade rows = %d; want 2 after a second change", n)
	}
}

func TestTransportHelpers(t *testing.T) {
	for _, c := range []struct {
		prev, cur string
		want      bool
	}{
		{"X25519MLKEM768", "x25519", true},
		{"SecP256r1MLKEM768", storage.TransportUnknown, true},
		{"", "x25519", false},
		{"x25519", "secp256r1", false},
		{"X25519MLKEM768", "SecP384r1MLKEM1024", false},
	} {
		if got := storage.IsTransportDowngrade(c.prev, c.cur); got != c.want {
			t.Errorf("IsTransportDowngrade(%q, %q) = %v; want %v", c.prev, c.cur, got, c.want)
		}
	}
	if v, k := storage.NormalizeTransport("1.3", "SecP256r1MLKEM768"); v != "1.3" || k != "SecP256r1MLKEM768" {
		t.Errorf("NormalizeTransport kept = %q %q", v, k)
	}
}
