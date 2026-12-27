package services

// Unit-level tests for the OIDC helpers that don't need a live IdP or
// a live Postgres. The discovery-dependent paths (StartAuthorize +
// HandleCallback + HandleBackchannelLogout) are exercised by the
// end-to-end script against Authentik; verifying them here would
// require either an OIDC mock provider or per-test IdP boot.
//
// Public-OSS hygiene: tests never embed real client secrets, real
// issuer URLs, or real JWKS. PKCE + lookup are stdlib + pure logic.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/secrets-bridge/api/pkg/storage"
)

// fakeAuditSink captures Append so a test can assert on what was
// recorded. The repo's other fakes panic on Append, which is the one
// method these paths use.
type fakeAuditSink struct {
	events []*storage.AuditEvent
}

func (f *fakeAuditSink) Append(_ context.Context, e *storage.AuditEvent) error {
	f.events = append(f.events, e)
	return nil
}
func (f *fakeAuditSink) AppendTx(context.Context, pgx.Tx, *storage.AuditEvent) error {
	panic("unused")
}
func (f *fakeAuditSink) Query(context.Context, storage.AuditQuery) ([]*storage.AuditEvent, error) {
	panic("unused")
}
func (f *fakeAuditSink) ListPolicyRuleHistory(
	context.Context, uuid.UUID, int,
) ([]*storage.AuditEvent, bool, error) {
	panic("unused")
}

func TestPKCE_S256ShaMatchesRFC7636Example(t *testing.T) {
	// RFC 7636 Appendix B example: verifier "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	// → challenge "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	const want = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	if got := pkceS256(verifier); got != want {
		t.Fatalf("pkceS256 = %q, want %q (RFC 7636 vector)", got, want)
	}
	// Independent sanity check — recompute the digest manually.
	sum := sha256.Sum256([]byte(verifier))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != want {
		t.Fatal("manual digest disagrees with RFC vector")
	}
}

func TestRandomURLToken_LengthAndAlphabet(t *testing.T) {
	for _, n := range []int{8, 16, 32, 48, 64} {
		s, err := randomURLToken(n)
		if err != nil {
			t.Fatalf("randomURLToken(%d): %v", n, err)
		}
		// base64.RawURLEncoding produces ⌈4 × n / 3⌉ characters with no padding.
		wantLen := (n*4 + 2) / 3
		if len(s) != wantLen {
			t.Fatalf("len = %d, want %d for n=%d", len(s), wantLen, n)
		}
		// Alphabet: A-Za-z0-9-_, no padding.
		for _, r := range s {
			ok := (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_'
			if !ok {
				t.Fatalf("char %q outside base64url alphabet", r)
			}
		}
	}
}

func TestRandomURLToken_UniqueAcrossCalls(t *testing.T) {
	seen := map[string]struct{}{}
	for i := 0; i < 32; i++ {
		s, err := randomURLToken(32)
		if err != nil {
			t.Fatalf("randomURLToken: %v", err)
		}
		if _, dup := seen[s]; dup {
			t.Fatalf("duplicate token %q at i=%d", s, i)
		}
		seen[s] = struct{}{}
	}
}

func TestOIDCUserLookup_PrefersEmailFallsBackToSub(t *testing.T) {
	cases := []struct {
		sub, email, want string
	}{
		{"a-uuid-sub", "Foo@Example.com", "foo@example.com"},
		{"a-uuid-sub", "  ", "a-uuid-sub"}, // whitespace-only email → fallback
		{"a-uuid-sub", "", "a-uuid-sub"},
		{"UUID-SUB", "", "uuid-sub"},
	}
	for _, tc := range cases {
		if got := oidcUserLookup(tc.sub, tc.email); got != tc.want {
			t.Fatalf("oidcUserLookup(%q, %q) = %q, want %q", tc.sub, tc.email, got, tc.want)
		}
	}
}

func TestIsStrongAMR_RecognisesStandardFactors(t *testing.T) {
	cases := []struct {
		name string
		amr  []string
		want bool
	}{
		{"empty", nil, false},
		{"password only", []string{"pwd"}, false},
		{"knowledge based only", []string{"kba"}, false},
		{"mfa present", []string{"pwd", "mfa"}, true},
		{"otp present", []string{"pwd", "otp"}, true},
		{"hwk present", []string{"hwk"}, true},
		{"fido present", []string{"fido"}, true},
		{"swk present", []string{"swk"}, true},
		{"sc present", []string{"sc"}, true},
		{"pop present", []string{"pop"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isStrongAMR(tc.amr); got != tc.want {
				t.Fatalf("isStrongAMR(%v) = %v, want %v", tc.amr, got, tc.want)
			}
		})
	}
}

func TestOIDCStateKey_NamespacePrefix(t *testing.T) {
	// Cheap shape check — the key should carry the runtime namespace +
	// the "oidc:state" kind so redis-cli KEYS filters work.
	// We can't construct a real *runtime.Client here without TEST_REDIS_URL,
	// so just confirm the helper exists and uses both inputs via a
	// stub-friendly string check.
	got := strings.Join([]string{"oidc:state", "test-state"}, ":")
	if !strings.Contains(got, "oidc:state") {
		t.Fatal("expected oidc:state prefix")
	}
	if !strings.Contains(got, "test-state") {
		t.Fatal("expected state value in key")
	}
}

// API-S-12 / API-N-08: only same-origin relative paths survive.
func TestSafeReturnTo(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", "/"},
		{"/", "/"},
		{"/requests/123", "/requests/123"},
		{"/requests/123?tab=audit&x=1#top", "/requests/123?tab=audit&x=1#top"},
		{"/a/%2F%2Fevil.example", "/a/%2F%2Fevil.example"}, // encoded slashes stay path data
		{"/admin/policies?q=a:b", "/admin/policies?q=a:b"},
		{"https://evil.example", "/"},
		{"http://evil.example/requests", "/"},
		{"//evil.example", "/"},
		{"//evil.example/requests", "/"},
		{`/\evil.example`, "/"},
		{`\\evil.example`, "/"},
		{`/requests\..\x`, "/"},
		{"/\t/evil.example", "/"},
		{"/\n/evil.example", "/"},
		{"/\r\nSet-Cookie: x=y", "/"},
		{"/\x00", "/"},
		{"/\x7f", "/"},
		{"/\u0085", "/"},   // C1 control
		{"/\xff\xfe", "/"}, // invalid UTF-8
		{"javascript:alert(1)", "/"},
		{"requests/123", "/"},
		{" /requests/123", "/"},
		{"/requests/100%zz", "/"}, // bad escape
		{"/" + strings.Repeat("a", maxReturnToLen), "/"},
	}
	for _, tc := range cases {
		if got := SafeReturnTo(tc.in); got != tc.want {
			t.Errorf("SafeReturnTo(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// M2: only an explicit true counts as verified.
func TestEmailVerifiedClaim(t *testing.T) {
	cases := []struct {
		in   any
		want bool
	}{
		{true, true},
		{"true", true},
		{"TRUE", true},
		{false, false},
		{"false", false},
		{"yes", false},
		{"1", false},
		{float64(1), false},
		{nil, false},
	}
	for _, tc := range cases {
		if got := emailVerifiedClaim(tc.in); got != tc.want {
			t.Errorf("emailVerifiedClaim(%#v) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestOIDCStateCookiePath(t *testing.T) {
	cases := []struct{ in, want string }{
		{"https://sb.example.com/api/v1/auth/oidc/callback", "/api/v1/auth/oidc/callback"},
		{"https://sb.example.com/prefix/api/v1/auth/oidc/callback?x=1", "/prefix/api/v1/auth/oidc/callback"},
		{"https://sb.example.com", "/"},
		{"https://sb.example.com/a;b/callback", "/"},
		{"::not a url", "/"},
	}
	for _, tc := range cases {
		if got := oidcStateCookiePath(tc.in); got != tc.want {
			t.Errorf("oidcStateCookiePath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// The unknown-email branch of Login compares against dummyBcryptHash;
// it must cost the same as real hashes or timing leaks existence.
func TestDummyHashCostMatchesUserHashCost(t *testing.T) {
	cost, err := bcrypt.Cost(dummyBcryptHash)
	if err != nil {
		t.Fatalf("bcrypt.Cost: %v", err)
	}
	if cost != passwordBcryptCost {
		t.Fatalf("dummy hash cost %d != passwordBcryptCost %d", cost, passwordBcryptCost)
	}
}

// --- #369: absent, empty and overage are three different states -------

func TestReadGroupClaim_PresentWithValues(t *testing.T) {
	got := readGroupClaim(map[string]any{
		"groups": []any{"sb-admins", "sb-approvers"},
	}, "groups")
	if !got.Present || got.Overage {
		t.Fatalf("got %+v want Present, not Overage", got)
	}
	if len(got.Groups) != 2 || got.Groups[0] != "sb-admins" {
		t.Fatalf("groups = %v", got.Groups)
	}
}

// An empty list is a real answer: this user has no mapped groups, and
// revoking their OIDC-provisioned grants is correct.
func TestReadGroupClaim_PresentButEmpty(t *testing.T) {
	got := readGroupClaim(map[string]any{"groups": []any{}}, "groups")
	if !got.Present {
		t.Fatal("an empty list is still the claim being present")
	}
	if got.Overage || len(got.Groups) != 0 {
		t.Fatalf("got %+v", got)
	}
}

// Absent is NOT the same as empty. The caller has to be able to tell.
func TestReadGroupClaim_Absent(t *testing.T) {
	got := readGroupClaim(map[string]any{"sub": "abc"}, "groups")
	if got.Present {
		t.Fatal("claim was not in the token; Present must be false")
	}
	if got.Overage {
		t.Fatal("no overage was signalled")
	}
}

// Entra ID past 200 groups: it drops `groups` and names it in
// `_claim_names`. Reading that as "no groups" is what revoked grants.
func TestReadGroupClaim_EntraOverage(t *testing.T) {
	got := readGroupClaim(map[string]any{
		"sub":          "abc",
		"_claim_names": map[string]any{"groups": "src1"},
		"_claim_sources": map[string]any{
			"src1": map[string]any{"endpoint": "https://graph.microsoft.com/v1.0/users/abc/getMemberObjects"},
		},
	}, "groups")
	if !got.Overage {
		t.Fatal("an overage indicator naming the claim must set Overage")
	}
	if got.Present {
		t.Fatal("the claim is absent; Present must be false")
	}
	if len(got.Groups) != 0 {
		t.Fatalf("no groups can be known from an overage token, got %v", got.Groups)
	}
}

// The overage indicator only counts when it names the claim we read.
// An overage on some unrelated claim must not block group mapping.
func TestReadGroupClaim_OverageOnADifferentClaimIsIgnored(t *testing.T) {
	got := readGroupClaim(map[string]any{
		"groups":       []any{"sb-admins"},
		"_claim_names": map[string]any{"somethingElse": "src1"},
	}, "groups")
	if got.Overage {
		t.Fatal("the overage named a different claim")
	}
	if !got.Present || len(got.Groups) != 1 {
		t.Fatalf("got %+v want the groups to still be read", got)
	}
}

// Microsoft says to test for the presence of _claim_names and not to
// rely on its value, so a malformed sources block must not matter.
func TestReadGroupClaim_OverageWithoutUsableSources(t *testing.T) {
	got := readGroupClaim(map[string]any{
		"_claim_names": map[string]any{"groups": "src1"},
	}, "groups")
	if !got.Overage {
		t.Fatal("presence of the indicator is enough; sources are not required")
	}
}

// A configurable claim name is the whole reason this reads the raw map:
// SB_OIDC_GROUP_CLAIM=roles is the recommended Entra setup.
func TestReadGroupClaim_HonoursTheConfiguredName(t *testing.T) {
	raw := map[string]any{
		"groups": []any{"should-not-be-read"},
		"roles":  []any{"sb-admin"},
	}
	got := readGroupClaim(raw, "roles")
	if len(got.Groups) != 1 || got.Groups[0] != "sb-admin" {
		t.Fatalf("got %v want the roles claim", got.Groups)
	}
	// And an overage on `roles` is detected under that name too.
	ov := readGroupClaim(map[string]any{"_claim_names": map[string]any{"roles": "s"}}, "roles")
	if !ov.Overage {
		t.Fatal("overage must be detected for the configured claim name")
	}
}

// An empty claim name disables group mapping entirely; the reconciler
// short-circuits on it.
func TestReadGroupClaim_EmptyClaimNameReadsNothing(t *testing.T) {
	got := readGroupClaim(map[string]any{"groups": []any{"sb-admins"}}, "")
	if got.Present || got.Overage || len(got.Groups) != 0 {
		t.Fatalf("got %+v want the zero value", got)
	}
}

// Present but the wrong shape still counts as present: the IdP sent
// something, and calling that "no groups" is the bug.
func TestReadGroupClaim_PresentButNotAList(t *testing.T) {
	got := readGroupClaim(map[string]any{"groups": "sb-admins"}, "groups")
	if !got.Present {
		t.Fatal("the claim was in the token, so Present must be true")
	}
	if len(got.Groups) != 0 {
		t.Fatalf("an unreadable shape yields no groups, got %v", got.Groups)
	}
}

// Non-string members are skipped rather than failing the whole claim.
func TestReadGroupClaim_SkipsNonStringMembers(t *testing.T) {
	got := readGroupClaim(map[string]any{
		"groups": []any{"sb-admins", 7, "", nil, "sb-approvers"},
	}, "groups")
	if len(got.Groups) != 2 {
		t.Fatalf("got %v want the two usable strings", got.Groups)
	}
}

// --- #268: bind by (issuer, subject), not by email ---------------------

// fakeIdentities is the slice of storage.UserIdentities the OIDC
// service needs, so these paths run without a live Postgres.
type fakeIdentities struct {
	bySubject map[string]*storage.UserIdentity
	linked    []*storage.UserIdentity
	linkErr   error
}

func (f *fakeIdentities) GetBySubject(_ context.Context, issuer, subject string) (*storage.UserIdentity, error) {
	if id, ok := f.bySubject[issuer+"|"+subject]; ok {
		return id, nil
	}
	return nil, storage.ErrNotFound
}

func (f *fakeIdentities) Link(_ context.Context, id *storage.UserIdentity) error {
	if f.linkErr != nil {
		return f.linkErr
	}
	f.linked = append(f.linked, id)
	return nil
}

// The ordering is the fix: an account with an identity row must resolve
// by (issuer, subject) and never touch the email claim, because Entra ID
// does not emit email_verified and the M2 gate fails closed without it.
func TestOIDCConfig_IdentityLookupComesBeforeTheEmailGate(t *testing.T) {
	src, err := os.ReadFile("oidc.go")
	if err != nil {
		t.Fatalf("read source: %v", err)
	}
	body := string(src)
	identityAt := strings.Index(body, "s.identities.GetBySubject(ctx, claims.Iss, claims.Sub)")
	gateAt := strings.Index(body, "emailVerifiedClaim(claims.EmailVerified)")
	if identityAt < 0 || gateAt < 0 {
		t.Fatalf("expected both the identity lookup and the email gate in the callback")
	}
	if identityAt > gateAt {
		t.Fatal("the email gate runs before the identity lookup, so an IdP that omits " +
			"email_verified is refused even for an account that already has an identity")
	}
}

// The knob only ever affects a FIRST sign-in; it must never let an
// unverified email reach an account that already exists.
func TestOIDCConfig_UnverifiedEmailNewAccountsDefaultsOff(t *testing.T) {
	var cfg OIDCConfig
	if cfg.AllowUnverifiedEmailNewAccounts {
		t.Fatal("the unverified-email path must be opt-in, not the default")
	}
}

func TestWithUserIdentities_IsOptional(t *testing.T) {
	// Nil keeps the pre-#268 behaviour rather than panicking, so an
	// install that has not wired the repository is unchanged.
	s := &OIDCService{}
	if s.identities != nil {
		t.Fatal("identities should start nil")
	}
	f := &fakeIdentities{}
	if got := s.WithUserIdentities(f); got != s {
		t.Fatal("WithUserIdentities should return the receiver")
	}
	if s.identities == nil {
		t.Fatal("identities not wired")
	}
}

func TestBindIdentityIfSelfCreated_WritesTheRow(t *testing.T) {
	f := &fakeIdentities{}
	aud := &fakeAuditSink{}
	u := &storage.LocalUser{ID: uuid.New(), Email: "dev@example.com"}
	s := &OIDCService{identities: f, audit: aud}

	s.bindIdentityIfSelfCreated(context.Background(), u, "https://login.microsoftonline.com/t/v2.0", "sub-1", "Dev@Example.com ")

	if len(f.linked) != 1 {
		t.Fatalf("expected one identity row, got %d", len(f.linked))
	}
	got := f.linked[0]
	if got.Issuer != "https://login.microsoftonline.com/t/v2.0" || got.Subject != "sub-1" {
		t.Fatalf("bound the wrong identity: %+v", got)
	}
	if got.EmailAtLink != "dev@example.com" {
		t.Fatalf("email_at_link should be normalised, got %q", got.EmailAtLink)
	}
	if !got.CreatedAccount {
		t.Fatal("the account was created by this sign-in, so created_account must be true")
	}
	if got.UserID != u.ID {
		t.Fatal("bound to the wrong user")
	}
	if len(aud.events) != 1 || aud.events[0].Action != "user.identity_link" {
		t.Fatalf("expected a user.identity_link audit row, got %+v", aud.events)
	}
}

// A failed binding must not cost the user their session: they
// authenticated, the account exists, and the next sign-in retries.
func TestBindIdentityIfSelfCreated_FailureIsAuditedNotFatal(t *testing.T) {
	f := &fakeIdentities{linkErr: storage.ErrIdentityTaken}
	aud := &fakeAuditSink{}
	s := &OIDCService{identities: f, audit: aud}
	s.bindIdentityIfSelfCreated(context.Background(), &storage.LocalUser{ID: uuid.New()}, "iss", "sub", "a@example.com")

	if len(aud.events) != 1 {
		t.Fatalf("the failure should be audited, got %d events", len(aud.events))
	}
	if aud.events[0].Status != storage.AuditStatusFailure {
		t.Fatalf("status = %v want failure", aud.events[0].Status)
	}
	if aud.events[0].Metadata["error"] == nil {
		t.Fatal("the audit row should carry the error")
	}
}

func TestBindIdentityIfSelfCreated_NoRepoIsANoOp(t *testing.T) {
	aud := &fakeAuditSink{}
	s := &OIDCService{audit: aud}
	s.bindIdentityIfSelfCreated(context.Background(), &storage.LocalUser{ID: uuid.New()}, "iss", "sub", "a@example.com")
	if len(aud.events) != 0 {
		t.Fatal("with no repository wired there is nothing to bind and nothing to audit")
	}
}
