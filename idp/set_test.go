package idp

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"
)

// stubIdP is an in-memory IdP double that declares its issuer.
type stubIdP struct {
	issuer     string
	verifyOnly bool
	id         *Identity
	err        error
	calls      int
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
	s.calls++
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
	if a.calls != 0 {
		t.Fatalf("connector a was asked to verify a token from another issuer (%d calls)", a.calls)
	}
}

func TestSetVerifyAccessTokenUnknownIssuer(t *testing.T) {
	a := &stubIdP{issuer: "https://a", id: &Identity{Subject: "from-a"}}
	s, err := NewSet([]Named{{"a", a}}, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, tok := range []string{tokenWithIssuer("https://evil"), "not-a-jwt", ""} {
		if _, err := s.VerifyAccessToken(context.Background(), tok); !errors.Is(err, ErrNoMatchingIdP) {
			t.Fatalf("token %q: err = %v, want ErrNoMatchingIdP", tok, err)
		}
	}
	if a.calls != 0 {
		t.Fatalf("connector a verified a token it does not issue (%d calls)", a.calls)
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
	if id.Provider != "second" || failing.calls != 1 {
		t.Fatalf("provider = %q, first.calls = %d", id.Provider, failing.calls)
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
