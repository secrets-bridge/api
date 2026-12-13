package main

// api#359 (skills#125): a Gateway replica heartbeat may carry the TLS
// version and key exchange of its connection to the control plane. The
// strict E2 decoder accepts the field, the replica view shows it, and a
// post-quantum to classical change is audited once.

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
)

func (f *gwFixture) heartbeatTransport(t *testing.T, gw gwEnrolled, replica, tlsVersion, keyExchange string) {
	t.Helper()
	hb := gwHeartbeatBody(replica)
	if keyExchange != "" {
		hb["transport"] = map[string]any{"tls_version": tlsVersion, "key_exchange": keyExchange}
	}
	if code, body := f.l.callAs(t, http.MethodPost, "/api/v1/gateways/"+gw.GatewayID+"/heartbeat",
		map[string]string{"X-Gateway-Secret": gw.GatewaySecret}, hb); code != http.StatusOK {
		t.Fatalf("heartbeat with transport = %d %s", code, body)
	}
}

type replicaTransport struct {
	TLSVersion  string `json:"tls_version"`
	KeyExchange string `json:"key_exchange"`
	PostQuantum bool   `json:"post_quantum"`
	ReportedAt  string `json:"reported_at"`
}

func (f *gwFixture) replicaTransport(t *testing.T, gatewayID, replica string) *replicaTransport {
	t.Helper()
	code, body := f.l.callAs(t, http.MethodGet, "/api/v1/admin/gateways/"+gatewayID, f.admin, nil)
	if code != http.StatusOK {
		t.Fatalf("detail = %d %s", code, body)
	}
	var d struct {
		Replicas []struct {
			ReplicaID string            `json:"replica_id"`
			Transport *replicaTransport `json:"transport"`
		} `json:"replicas"`
	}
	mustJSON(t, body, &d)
	for _, r := range d.Replicas {
		if r.ReplicaID == replica {
			return r.Transport
		}
	}
	t.Fatalf("replica %s not in %s", replica, body)
	return nil
}

func TestLive_GatewayTransport_ReportedAndDowngradeAudited(t *testing.T) {
	f := newGatewayFixture(t)
	gw := f.enrolled(t, "pq-gw")
	replica := uuid.NewString()

	f.heartbeatTransport(t, gw, replica, "", "")
	if tr := f.replicaTransport(t, gw.GatewayID, replica); tr != nil {
		t.Fatalf("before any report: %+v; want none", tr)
	}
	f.heartbeatTransport(t, gw, replica, "1.3", "X25519MLKEM768")
	if tr := f.replicaTransport(t, gw.GatewayID, replica); tr == nil || !tr.PostQuantum || tr.TLSVersion != "1.3" || tr.KeyExchange != "X25519MLKEM768" || tr.ReportedAt == "" {
		t.Fatalf("after a PQ report: %+v", tr)
	}
	// No transport in the next heartbeat keeps the last report.
	f.heartbeatTransport(t, gw, replica, "", "")
	if tr := f.replicaTransport(t, gw.GatewayID, replica); tr == nil || tr.KeyExchange != "X25519MLKEM768" {
		t.Fatalf("after a heartbeat without transport: %+v; want the last report kept", tr)
	}

	f.heartbeatTransport(t, gw, replica, "1.2", "x25519")
	f.heartbeatTransport(t, gw, replica, "1.2", "x25519")
	if tr := f.replicaTransport(t, gw.GatewayID, replica); tr == nil || tr.PostQuantum || tr.KeyExchange != "x25519" {
		t.Fatalf("after a classical report: %+v", tr)
	}
	rows := f.l.auditRows(t, "gateway.transport.downgraded")
	if len(rows) != 1 {
		t.Fatalf("downgrade audits = %d; want 1", len(rows))
	}
	if m := rows[0].Metadata; m["replica_id"] != replica || m["previous_key_exchange"] != "X25519MLKEM768" || m["key_exchange"] != "x25519" {
		t.Fatalf("downgrade metadata = %v", m)
	}

	// Free text is stored as unknown, never echoed.
	f.heartbeatTransport(t, gw, replica, "9.9", "not-a-group")
	if tr := f.replicaTransport(t, gw.GatewayID, replica); tr == nil || tr.TLSVersion != "unknown" || tr.KeyExchange != "unknown" {
		t.Fatalf("free text = %+v; want unknown, unknown", tr)
	}
}
