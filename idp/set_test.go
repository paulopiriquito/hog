package idp

import (
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// stubIdP is an in-memory IdP double that declares its issuer.
type stubIdP struct {
	issuer     string
	verifyOnly bool
	id         *Identity
	err        error
	calls      atomic.Int64
}

func (s *stubIdP) AuthCodeURL(state, nonce, codeVerifier string) string {
	return s.issuer + "/authorize"
}
func (s *stubIdP) Exchange(context.Context, string, string, string) (*Tokens, *Identity, error) {
	return &Tokens{AccessToken: "at", Expiry: time.Now().Add(time.Hour)}, s.id, nil
}
func (s *stubIdP) Refresh(context.Context, string) (*Tokens, error)         { return nil, nil }
func (s *stubIdP) Verify(context.Context, string) (*Identity, error)        { return s.id, s.err }
func (s *stubIdP) LogoutURL(string, string) (string, bool)                  { return "", false }
func (s *stubIdP) UserInfo(context.Context, string) (map[string]any, error) { return nil, nil }
func (s *stubIdP) UsesPKCE() bool                                           { return true }
func (s *stubIdP) Issuer() string                                           { return s.issuer }
func (s *stubIdP) VerificationOnly() bool                                   { return s.verifyOnly }
func (s *stubIdP) VerifyAccessToken(context.Context, string) (*Identity, error) {
	s.calls.Add(1)
	if s.err != nil {
		return nil, s.err
	}
	return s.id, nil
}

// plainIdP wraps a stub and hides Issuer(), like a custom connector that does
// not implement IssuerAware.
type plainIdP struct{ IdP }

// tokenWithIssuer builds an unsigned compact JWT whose payload carries iss.
func tokenWithIssuer(iss string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none"}`)) + "." + enc([]byte(`{"iss":"`+iss+`"}`)) + ".sig"
}

func TestNewSetRejectsBadEntries(t *testing.T) {
	a := &stubIdP{issuer: "https://a"}
	cases := map[string][]Named{
		"empty set":                {},
		"nil connector":            {{Name: "a", IdP: nil}},
		"duplicate name":           {{Name: "a", IdP: a}, {Name: "a", IdP: a}},
		"empty name among several": {{Name: "", IdP: a}, {Name: "b", IdP: a}},
	}
	for name, entries := range cases {
		if _, err := NewSet(entries, ""); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestSetDefaultIsFirstLoginCapable(t *testing.T) {
	verifier := &stubIdP{issuer: "https://v", verifyOnly: true}
	a := &stubIdP{issuer: "https://a"}
	b := &stubIdP{issuer: "https://b"}
	s, err := NewSet([]Named{{"v", verifier}, {"a", a}, {"b", b}}, "")
	if err != nil {
		t.Fatal(err)
	}
	name, p, ok := s.Default()
	if !ok || name != "a" || p != IdP(a) {
		t.Fatalf("Default() = %q, %v, %v; want a", name, p, ok)
	}
	if got := s.Names(); len(got) != 3 || got[0] != "v" || got[1] != "a" || got[2] != "b" {
		t.Fatalf("Names() = %v", got)
	}
	if got := s.LoginNames(); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("LoginNames() = %v", got)
	}
	if s.Len() != 3 {
		t.Fatalf("Len() = %d", s.Len())
	}
}

func TestSetExplicitDefault(t *testing.T) {
	a := &stubIdP{issuer: "https://a"}
	b := &stubIdP{issuer: "https://b"}
	v := &stubIdP{issuer: "https://v", verifyOnly: true}
	s, err := NewSet([]Named{{"a", a}, {"b", b}}, "b")
	if err != nil {
		t.Fatal(err)
	}
	if name, _, _ := s.Default(); name != "b" {
		t.Fatalf("Default() = %q, want b", name)
	}
	if _, err := NewSet([]Named{{"a", a}}, "nope"); err == nil {
		t.Fatal("unknown default: want error")
	}
	if _, err := NewSet([]Named{{"a", a}, {"v", v}}, "v"); err == nil {
		t.Fatal("verification-only default: want error")
	}
}

func TestSetLoginResolves(t *testing.T) {
	a := &stubIdP{issuer: "https://a"}
	v := &stubIdP{issuer: "https://v", verifyOnly: true}
	s, err := NewSet([]Named{{"a", a}, {"v", v}}, "")
	if err != nil {
		t.Fatal(err)
	}
	if name, p, ok := s.Login(""); !ok || name != "a" || p != IdP(a) {
		t.Fatalf(`Login("") = %q, %v, %v`, name, p, ok)
	}
	if name, _, ok := s.Login("a"); !ok || name != "a" {
		t.Fatalf(`Login("a") = %q, %v`, name, ok)
	}
	if _, _, ok := s.Login("v"); ok {
		t.Fatal("a verification-only IdP must not be offered for login")
	}
	if _, _, ok := s.Login("nope"); ok {
		t.Fatal("an unknown name must not resolve")
	}
	onlyVerifier, err := NewSet([]Named{{"v", v}}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := onlyVerifier.Login(""); ok {
		t.Fatal("a set with no login-capable IdP has no default")
	}
}

func TestSingleWrapsOneNamelessIdP(t *testing.T) {
	if Single(nil) != nil {
		t.Fatal("Single(nil) must be nil")
	}
	a := &stubIdP{issuer: "https://a"}
	s := Single(a)
	if name, p, ok := s.Login(""); !ok || name != "" || p != IdP(a) {
		t.Fatalf(`Login("") = %q, %v, %v`, name, p, ok)
	}
}

func TestSetVerifyAccessTokenRoutesByIssuer(t *testing.T) {
	a := &stubIdP{issuer: "https://a", id: &Identity{Subject: "from-a"}}
	b := &stubIdP{issuer: "https://b", id: &Identity{Subject: "from-b"}}
	s, err := NewSet([]Named{{"a", a}, {"b", b}}, "")
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.VerifyAccessToken(context.Background(), tokenWithIssuer("https://b"))
	if err != nil {
		t.Fatal(err)
	}
	if id.Subject != "from-b" || id.Provider != "b" {
		t.Fatalf("identity = %+v, want from-b via b", id)
	}
	if n := a.calls.Load(); n != 0 {
		t.Fatalf("connector a was asked to verify a token from another issuer (%d calls)", n)
	}
}

func TestSetVerifyAccessTokenUnknownIssuer(t *testing.T) {
	a := &stubIdP{issuer: "https://a", id: &Identity{Subject: "from-a"}}
	b := &stubIdP{issuer: "https://b", id: &Identity{Subject: "from-b"}}
	s, err := NewSet([]Named{{"a", a}, {"b", b}}, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, tok := range []string{tokenWithIssuer("https://evil"), "not-a-jwt", ""} {
		if _, err := s.VerifyAccessToken(context.Background(), tok); !errors.Is(err, ErrNoMatchingIdP) {
			t.Fatalf("token %q: err = %v, want ErrNoMatchingIdP", tok, err)
		}
	}
	if na, nb := a.calls.Load(), b.calls.Load(); na != 0 || nb != 0 {
		t.Fatalf("a connector verified a token it does not issue (a: %d calls, b: %d calls)", na, nb)
	}
}

func TestSetVerifyAccessTokenTriesConnectorsWithoutIssuer(t *testing.T) {
	failing := &stubIdP{err: errors.New("bad signature")}
	ok := &stubIdP{id: &Identity{Subject: "from-custom"}}
	s, err := NewSet([]Named{{"first", plainIdP{failing}}, {"second", plainIdP{ok}}}, "")
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.VerifyAccessToken(context.Background(), tokenWithIssuer("https://whatever"))
	if err != nil {
		t.Fatal(err)
	}
	if id.Provider != "second" || failing.calls.Load() != 1 {
		t.Fatalf("provider = %q, first.calls = %d", id.Provider, failing.calls.Load())
	}
}

func TestSetVerifyAccessTokenReportsVerifierError(t *testing.T) {
	want := errors.New("token expired")
	a := &stubIdP{issuer: "https://a", err: want}
	s, err := NewSet([]Named{{"a", a}}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifyAccessToken(context.Background(), tokenWithIssuer("https://a")); !errors.Is(err, want) {
		t.Fatalf("err = %v, want the connector's own error", err)
	}
}

func TestSetVerifyAccessTokenLeavesConnectorIdentityUntouched(t *testing.T) {
	shared := &Identity{Subject: "from-a"}
	s, err := NewSet([]Named{{"a", &stubIdP{issuer: "https://a", id: shared}}}, "")
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.VerifyAccessToken(context.Background(), tokenWithIssuer("https://a"))
	if err != nil {
		t.Fatal(err)
	}
	if id.Subject != "from-a" || id.Provider != "a" {
		t.Fatalf("identity = %+v, want from-a via a", id)
	}
	if shared.Provider != "" {
		t.Fatalf("the connector's own identity was mutated: Provider = %q", shared.Provider)
	}
}

func TestSetVerifyAccessTokenConcurrentSharedIdentity(t *testing.T) {
	a := &stubIdP{issuer: "https://a", id: &Identity{Subject: "from-a"}}
	s, err := NewSet([]Named{{"a", a}}, "")
	if err != nil {
		t.Fatal(err)
	}
	const n = 8
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id, err := s.VerifyAccessToken(context.Background(), tokenWithIssuer("https://a"))
			if err != nil || id.Provider != "a" {
				t.Errorf("VerifyAccessToken = %+v, %v", id, err)
			}
		}()
	}
	wg.Wait()
	if got := a.calls.Load(); got != n {
		t.Fatalf("calls = %d, want %d", got, n)
	}
}

func TestSetVerifyAccessTokenSoleConnectorIsNotPreFiltered(t *testing.T) {
	tokens := []string{tokenWithIssuer("https://other"), "not-a-jwt", ""}
	rejected := errors.New("rejected by the connector")
	for _, tok := range tokens {
		accepting := &stubIdP{issuer: "https://a", id: &Identity{Subject: "from-a"}}
		id, err := Single(accepting).VerifyAccessToken(context.Background(), tok)
		if err != nil || id == nil || id.Subject != "from-a" {
			t.Fatalf("token %q: got %+v, %v; want the connector's identity", tok, id, err)
		}
		rejecting := &stubIdP{issuer: "https://a", err: rejected}
		if _, err := Single(rejecting).VerifyAccessToken(context.Background(), tok); !errors.Is(err, rejected) {
			t.Fatalf("token %q: err = %v, want the connector's own error", tok, err)
		}
		if n := rejecting.calls.Load(); n != 1 {
			t.Fatalf("token %q: calls = %d, want 1", tok, n)
		}
	}
}

func TestSetVerifyAccessTokenEmptyIssuerIsAgnostic(t *testing.T) {
	other := &stubIdP{issuer: "https://a", id: &Identity{Subject: "from-a"}}
	agnostic := &stubIdP{issuer: "", id: &Identity{Subject: "from-agnostic"}}
	s, err := NewSet([]Named{{"a", other}, {"any", agnostic}}, "")
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.VerifyAccessToken(context.Background(), tokenWithIssuer("https://whatever"))
	if err != nil {
		t.Fatal(err)
	}
	if id.Provider != "any" || other.calls.Load() != 0 {
		t.Fatalf("provider = %q, a.calls = %d", id.Provider, other.calls.Load())
	}
}

func TestSetNilReceiverReadsAsEmpty(t *testing.T) {
	var s *Set
	if n := s.Len(); n != 0 {
		t.Errorf("Len() = %d", n)
	}
	if p, ok := s.Get("a"); ok || p != nil {
		t.Errorf("Get() = %v, %v", p, ok)
	}
	if name, p, ok := s.Default(); ok || p != nil || name != "" {
		t.Errorf("Default() = %q, %v, %v", name, p, ok)
	}
	for _, in := range []string{"", "a"} {
		if name, p, ok := s.Login(in); ok || p != nil || name != "" {
			t.Errorf("Login(%q) = %q, %v, %v", in, name, p, ok)
		}
	}
	if got := s.Names(); len(got) != 0 {
		t.Errorf("Names() = %v", got)
	}
	if got := s.LoginNames(); len(got) != 0 {
		t.Errorf("LoginNames() = %v", got)
	}
	id, err := s.VerifyAccessToken(context.Background(), tokenWithIssuer("https://a"))
	if id != nil || !errors.Is(err, ErrNoMatchingIdP) {
		t.Errorf("VerifyAccessToken() = %v, %v; want nil, ErrNoMatchingIdP", id, err)
	}
}

func TestSetVerifyAccessTokenNilIdentityIsNotAcceptance(t *testing.T) {
	// A stub with neither id nor err returns (nil, nil).
	empty := &stubIdP{issuer: "https://a"}
	next := &stubIdP{issuer: "https://a", id: &Identity{Subject: "from-b"}}
	s, err := NewSet([]Named{{"a", empty}, {"b", next}}, "")
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.VerifyAccessToken(context.Background(), tokenWithIssuer("https://a"))
	if err != nil {
		t.Fatal(err)
	}
	if id.Provider != "b" || empty.calls.Load() != 1 {
		t.Fatalf("provider = %q, a.calls = %d", id.Provider, empty.calls.Load())
	}

	none, err := NewSet([]Named{{"a", empty}, {"b", &stubIdP{issuer: "https://a"}}}, "")
	if err != nil {
		t.Fatal(err)
	}
	if id, err := none.VerifyAccessToken(context.Background(), tokenWithIssuer("https://a")); id != nil || err == nil {
		t.Fatalf("got %v, %v; want no identity and an error", id, err)
	}
}

func TestSetVerifyAccessTokenSharedIssuerFallsThrough(t *testing.T) {
	first := &stubIdP{issuer: "https://a", err: errors.New("wrong audience")}
	second := &stubIdP{issuer: "https://a", id: &Identity{Subject: "from-second"}}
	s, err := NewSet([]Named{{"first", first}, {"second", second}}, "")
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.VerifyAccessToken(context.Background(), tokenWithIssuer("https://a"))
	if err != nil {
		t.Fatal(err)
	}
	if id.Provider != "second" || first.calls.Load() != 1 {
		t.Fatalf("provider = %q, first.calls = %d", id.Provider, first.calls.Load())
	}
}

func TestNewSetCopiesEntries(t *testing.T) {
	entries := []Named{{"a", &stubIdP{issuer: "https://a"}}, {"b", &stubIdP{issuer: "https://b"}}}
	s, err := NewSet(entries, "")
	if err != nil {
		t.Fatal(err)
	}
	entries[0] = Named{Name: "mutated", IdP: entries[1].IdP}
	if got := s.Names(); !slices.Equal(got, []string{"a", "b"}) {
		t.Fatalf("Names() = %v, want [a b]", got)
	}
}

func TestOIDCDeclaresItsIssuer(t *testing.T) {
	f := newFakeIdP(t, "client")
	p, err := newOIDC(context.Background(), oidcConfig{
		Issuer: f.srv.URL, ClientID: "client", ClientSecret: "s", RedirectURL: "https://app/cb",
	})
	if err != nil {
		t.Fatal(err)
	}
	ia, ok := p.(IssuerAware)
	if !ok || ia.Issuer() != f.srv.URL {
		t.Fatalf("oidc connector issuer = %v (IssuerAware: %v), want %s", ia, ok, f.srv.URL)
	}
}
