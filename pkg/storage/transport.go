package storage

import "time"

// Transport is the TLS an agent or a Gateway replica reported for its
// connection to the control plane (skills#125, api#359). It is
// self-reported and display only: nothing authorises on it. It
// describes the client to load balancer hop.
type Transport struct {
	// TLSVersion is "1.2", "1.3" or TransportUnknown.
	TLSVersion string
	// KeyExchange is an IANA TLS Supported Groups name from the closed
	// set below, or TransportUnknown.
	KeyExchange string
	ReportedAt  time.Time
}

// TransportUnknown is stored for a reported value outside the closed sets.
const TransportUnknown = "unknown"

var transportTLSVersions = map[string]bool{"1.2": true, "1.3": true}

// transportKeyExchanges maps each accepted group to whether it is a
// post-quantum hybrid. Keep it in step with the CHECK constraints in
// migration 0052.
var transportKeyExchanges = map[string]bool{
	"X25519MLKEM768":     true,
	"SecP256r1MLKEM768":  true,
	"SecP384r1MLKEM1024": true,
	"x25519":             false,
	"secp256r1":          false,
	"secp384r1":          false,
	"secp521r1":          false,
}

// NormalizeTransport maps reported values onto the closed sets, so a
// client can never write free text: anything not recognised becomes
// TransportUnknown.
func NormalizeTransport(tlsVersion, keyExchange string) (string, string) {
	if !transportTLSVersions[tlsVersion] {
		tlsVersion = TransportUnknown
	}
	if _, ok := transportKeyExchanges[keyExchange]; !ok {
		keyExchange = TransportUnknown
	}
	return tlsVersion, keyExchange
}

// IsPostQuantumKeyExchange reports whether group is a post-quantum
// hybrid key exchange.
func IsPostQuantumKeyExchange(group string) bool {
	return transportKeyExchanges[group]
}

// IsTransportDowngrade reports whether a report of current after prev
// went from a post-quantum group to one that is not.
func IsTransportDowngrade(prev, current string) bool {
	return IsPostQuantumKeyExchange(prev) && !IsPostQuantumKeyExchange(current)
}

// derefTransport reads a nullable transport column; NULL reads as
// TransportUnknown.
func derefTransport(s *string) string {
	if s == nil || *s == "" {
		return TransportUnknown
	}
	return *s
}
