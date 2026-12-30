package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/paulopiriquito/hog/v2/chain"
	"github.com/paulopiriquito/hog/v2/idp"
	"github.com/paulopiriquito/hog/v2/session"
)

// fakeBearer is a minimal BearerVerifier double.
type fakeBearer struct {
	id   *idp.Identity
	err  error
	ui   map[string]any
	uerr error
	uiN  int
}

func (f *fakeBearer) VerifyAccessToken(ctx context.Context, raw string) (*idp.Identity, error) {
	return f.id, f.err
}
func (f *fakeBearer) UserInfo(ctx context.Context, at string) (map[string]any, error) {
	f.uiN++
	return f.ui, f.uerr
}

func probe(seen *bool, subj *string, groups *string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p, ok := session.FromContext(r.Context()); ok {
			*seen = true
			*subj = p.Subject
			if len(p.Groups) > 0 {
				*groups = p.Groups[0]
			}
		}
		if hasBearerError(r.Context()) {
			w.Header().Set("X-Probe-Bearer-Error", "1")
		}
	})
}

func TestBearerGateValidTokenOnly(t *testing.T) {
	v := &fakeBearer{id: &idp.Identity{Subject: "u-1", Claims: map[string]any{"email": "e@x.co"}}}
	idCfg := session.IdentityConfig{Claims: []string{"email"}, UserInfo: "auto"}
	var seen bool
	var subj, grp string
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer abc")
	chain.Compose(probe(&seen, &subj, &grp), BearerGate(v, idCfg, nil)).ServeHTTP(httptest.NewRecorder(), req)
	if !seen || subj != "u-1" {
		t.Fatalf("principal not resolved: seen=%v subj=%q", seen, subj)
	}
	if v.uiN != 0 {
		t.Fatalf("userinfo should not be called when token has the claims, got %d", v.uiN)
	}
}

func TestBearerGateUserInfoFallback(t *testing.T) {
	v := &fakeBearer{
		id: &idp.Identity{Subject: "u-1", Claims: map[string]any{}},
		ui: map[string]any{"isMemberOf": []any{"cn=admins,ou=applicationRole"}},
	}
	idCfg := session.IdentityConfig{
		Groups:   &session.GroupsConfig{Source: "isMemberOf", Match: []string{"ou=applicationRole"}, Render: "cn", As: "groups"},
		UserInfo: "auto",
	}
	var seen bool
	var subj, grp string
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer abc")
	chain.Compose(probe(&seen, &subj, &grp), BearerGate(v, idCfg, nil)).ServeHTTP(httptest.NewRecorder(), req)
	if v.uiN != 1 {
		t.Fatalf("userinfo should be called once, got %d", v.uiN)
	}
	if grp != "admins" {
		t.Fatalf("group from userinfo = %q", grp)
	}
}

func TestBearerGateUserInfoFailureBestEffort(t *testing.T) {
	v := &fakeBearer{
		id:   &idp.Identity{Subject: "u-1", Claims: map[string]any{}},
		uerr: errors.New("userinfo down"),
	}
	idCfg := session.IdentityConfig{Groups: &session.GroupsConfig{Source: "isMemberOf"}, UserInfo: "auto"}
	var seen bool
	var subj, grp string
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer abc")
	chain.Compose(probe(&seen, &subj, &grp), BearerGate(v, idCfg, nil)).ServeHTTP(httptest.NewRecorder(), req)
	if !seen || subj != "u-1" {
		t.Fatal("must proceed best-effort with a token-only principal")
	}
}

func TestBearerGateInvalidTokenFlags(t *testing.T) {
	v := &fakeBearer{err: errors.New("bad token")}
	var seen bool
	var subj, grp string
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer abc")
	chain.Compose(probe(&seen, &subj, &grp), BearerGate(v, session.IdentityConfig{}, nil)).ServeHTTP(rec, req)
	if seen {
		t.Fatal("invalid token must not yield a principal")
	}
	if rec.Header().Get("X-Probe-Bearer-Error") != "1" {
		t.Fatal("invalid_token flag not set in context")
	}
}

func TestBearerGateEmptySubjectRejected(t *testing.T) {
	v := &fakeBearer{id: &idp.Identity{Subject: "", Claims: map[string]any{"email": "e@x.co"}}}
	var seen bool
	var subj, grp string
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer abc")
	chain.Compose(probe(&seen, &subj, &grp), BearerGate(v, session.IdentityConfig{}, nil)).ServeHTTP(rec, req)
	if seen {
		t.Fatal("a token with no subject must not yield a principal")
	}
	if rec.Header().Get("X-Probe-Bearer-Error") != "1" {
		t.Fatal("empty-subject token should flag invalid_token (fail-closed)")
	}
}

func TestBearerGateNilIdentityRejected(t *testing.T) {
	v := &fakeBearer{id: nil, err: nil} // verifier returns (nil, nil)
	var seen bool
	var subj, grp string
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer abc")
	chain.Compose(probe(&seen, &subj, &grp), BearerGate(v, session.IdentityConfig{}, nil)).ServeHTTP(rec, req)
	if seen {
		t.Fatal("nil identity must not yield a principal")
	}
	if rec.Header().Get("X-Probe-Bearer-Error") != "1" {
		t.Fatal("nil identity should flag invalid_token (fail-closed)")
	}
}

func TestBearerGateNoHeaderAndCookieWins(t *testing.T) {
	v := &fakeBearer{id: &idp.Identity{Subject: "bearer"}}
	// no Authorization header ⇒ pass through, no principal
	var seen bool
	var subj, grp string
	chain.Compose(probe(&seen, &subj, &grp), BearerGate(v, session.IdentityConfig{}, nil)).
		ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	if seen {
		t.Fatal("no header must not resolve a principal")
	}
	// cookie already authenticated ⇒ bearer skipped (principal unchanged)
	seen, subj = false, ""
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer abc")
	req = req.WithContext(session.WithPrincipal(req.Context(), &session.Principal{Subject: "cookie"}))
	chain.Compose(probe(&seen, &subj, &grp), BearerGate(v, session.IdentityConfig{}, nil)).
		ServeHTTP(httptest.NewRecorder(), req)
	if subj != "cookie" {
		t.Fatalf("cookie principal must win over bearer, got %q", subj)
	}
}

func TestBearerGateEmptySubjectSkipsUserInfoWhenUnconfigured(t *testing.T) {
	// No subjectClaim configured (so subject can only ever come from `sub`) and the
	// token's `sub` is empty: the subject can never be recovered, so BearerGate must
	// fail closed without paying for a userinfo round-trip, even though Groups asks
	// for one.
	v := &fakeBearer{id: &idp.Identity{Subject: "", Claims: map[string]any{}}}
	idCfg := session.IdentityConfig{Groups: &session.GroupsConfig{Source: "isMemberOf"}, UserInfo: "auto"}
	var seen bool
	var subj, grp string
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer abc")
	chain.Compose(probe(&seen, &subj, &grp), BearerGate(v, idCfg, nil)).ServeHTTP(rec, req)
	if seen {
		t.Fatal("empty sub with no subjectClaim configured must not yield a principal")
	}
	if rec.Header().Get("X-Probe-Bearer-Error") != "1" {
		t.Fatal("must flag invalid_token (fail-closed)")
	}
	if v.uiN != 0 {
		t.Fatalf("userinfo must not be called when the subject can never be recovered, got %d calls", v.uiN)
	}
}

func TestBearerGateSubjectFromConfiguredClaim(t *testing.T) {
	// Some providers' access tokens carry no sub; the configured claim supplies the subject.
	v := &fakeBearer{id: &idp.Identity{Subject: "", Claims: map[string]any{"uid": "u-10427"}}}
	var seen bool
	var subj, grp string
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer abc")
	chain.Compose(probe(&seen, &subj, &grp), BearerGate(v, session.IdentityConfig{SubjectClaim: "uid", UserInfo: "never"}, nil)).ServeHTTP(rec, req)
	if !seen || subj != "u-10427" {
		t.Fatalf("seen=%v subject=%q; want a principal with the uid subject", seen, subj)
	}
}

func TestBearerGateSetStampsVerifyingIdP(t *testing.T) {
	a := &fakeIdP{verifyErr: errors.New("not issued by a")}
	b := &fakeIdP{
		exchID:   &idp.Identity{Subject: "u-b", Claims: map[string]any{}},
		userinfo: map[string]any{"email": "b@x.co"},
	}
	set, err := idp.NewSet([]idp.Named{{Name: "a", IdP: a}, {Name: "b", IdP: b}}, "")
	if err != nil {
		t.Fatal(err)
	}
	idCfg := session.IdentityConfig{Claims: []string{"email"}, UserInfo: "auto"}

	var got *session.Principal
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = session.FromContext(r.Context())
	})
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer abc")
	chain.Compose(next, BearerGateSet(set, idCfg, nil)).ServeHTTP(httptest.NewRecorder(), req)

	if got == nil {
		t.Fatal("no principal resolved")
	}
	if got.IdP != "b" || got.Subject != "u-b" {
		t.Fatalf("principal = %+v, want u-b from b", got)
	}
	// The missing claim is fetched from the userinfo endpoint of the IdP that
	// verified the token, not from the first one in the set.
	if got.Passport["email"] != "b@x.co" {
		t.Fatalf("passport = %v, want email from b's userinfo", got.Passport)
	}
}

func TestBearerGateSetNoIdPAcceptsToken(t *testing.T) {
	a := &fakeIdP{verifyErr: errors.New("not issued by a")}
	set, err := idp.NewSet([]idp.Named{{Name: "a", IdP: a}}, "")
	if err != nil {
		t.Fatal(err)
	}
	var seen bool
	var subj, grp string
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer abc")
	chain.Compose(probe(&seen, &subj, &grp), BearerGateSet(set, session.IdentityConfig{UserInfo: "never"}, nil)).ServeHTTP(rec, req)
	if seen {
		t.Fatal("a token no IdP accepts must not authenticate")
	}
	if rec.Header().Get("X-Probe-Bearer-Error") != "1" {
		t.Fatal("the context must be marked invalid_token")
	}
}

// Only idp.Set vouches for an IdP name; a lone verifier's claim to one is dropped.
func TestBearerGateIgnoresVerifierSuppliedProvider(t *testing.T) {
	v := &fakeBearer{id: &idp.Identity{Subject: "u-1", Provider: "forged"}}

	var got *session.Principal
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = session.FromContext(r.Context())
	})
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer abc")
	chain.Compose(next, BearerGate(v, session.IdentityConfig{UserInfo: "never"}, nil)).ServeHTTP(httptest.NewRecorder(), req)

	if got == nil {
		t.Fatal("no principal resolved")
	}
	if got.IdP != "" {
		t.Fatalf("principal IdP = %q, want empty", got.IdP)
	}
	if v.id.Provider != "forged" {
		t.Fatal("the verifier's identity must not be mutated")
	}
}

// failingUserInfoIdP counts userinfo calls, all of which fail.
type failingUserInfoIdP struct {
	*fakeIdP
	calls int
}

func (f *failingUserInfoIdP) UserInfo(context.Context, string) (map[string]any, error) {
	f.calls++
	return nil, errors.New("userinfo down")
}

func TestBearerGateSetUserInfoFailureKeepsIdP(t *testing.T) {
	a := &fakeIdP{verifyErr: errors.New("not issued by a")}
	b := &failingUserInfoIdP{fakeIdP: &fakeIdP{exchID: &idp.Identity{Subject: "u-b", Claims: map[string]any{}}}}
	set, err := idp.NewSet([]idp.Named{{Name: "a", IdP: a}, {Name: "b", IdP: b}}, "")
	if err != nil {
		t.Fatal(err)
	}
	idCfg := session.IdentityConfig{Claims: []string{"email"}, UserInfo: "auto"}

	var got *session.Principal
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = session.FromContext(r.Context())
	})
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer abc")
	chain.Compose(next, BearerGateSet(set, idCfg, nil)).ServeHTTP(httptest.NewRecorder(), req)

	if b.calls != 1 {
		t.Fatalf("userinfo calls = %d, want 1", b.calls)
	}
	if got == nil || got.Subject != "u-b" || got.IdP != "b" {
		t.Fatalf("principal = %+v, want token-only u-b from b", got)
	}
}

func TestBearerGateSetNilSetRejects(t *testing.T) {
	var seen bool
	var subj, grp string
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer abc")
	chain.Compose(probe(&seen, &subj, &grp), BearerGateSet(nil, session.IdentityConfig{UserInfo: "never"}, nil)).ServeHTTP(rec, req)
	if seen {
		t.Fatal("a nil set must not authenticate")
	}
	if rec.Header().Get("X-Probe-Bearer-Error") != "1" {
		t.Fatal("the context must be marked invalid_token")
	}
}
