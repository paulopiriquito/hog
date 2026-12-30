package session

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/paulopiriquito/hog/v2/idp"
)

func testManager(t *testing.T, mut func(*Config)) Manager {
	t.Helper()
	cfg := Config{
		CookieName: "hog_session", Key: []byte(key32), TTL: time.Hour,
		FingerprintHeaders: []string{"User-Agent"},
		PassportClaims:     []string{"email", "name"},
		Groups:             &GroupsConfig{Source: "isMemberOf", Match: []string{"ou=applicationRole"}, Render: "cn", As: "groups"},
		InfoPath:           "/auth/session", PostLogoutRedirect: "/",
	}
	if mut != nil {
		mut(&cfg)
	}
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func login(r *http.Request) *http.Request {
	r.Header.Set("User-Agent", "Mozilla/5.0")
	return r
}

func TestManagerRoundTripAndDiscardsRefreshToken(t *testing.T) {
	m := testManager(t, nil)
	idt := &idp.Identity{Subject: "u-9", Claims: map[string]any{"name": "Alice"}}
	userinfo := map[string]any{
		"email":      "alice@x.co",
		"isMemberOf": []any{"cn=APP-ROLE-myapp-admin,ou=myapp,ou=applicationRole,ou=role,o=example.com"},
	}
	tok := &idp.Tokens{AccessToken: "at", RefreshToken: "rt-SECRET", Expiry: time.Now().Add(time.Hour)}

	wr := httptest.NewRecorder()
	rq := login(httptest.NewRequest("GET", "/", nil))
	if err := m.Issue(wr, rq, idt, userinfo, tok); err != nil {
		t.Fatal(err)
	}
	for _, c := range wr.Result().Cookies() {
		if containsStr(c.Value, "rt-SECRET") {
			t.Fatal("refresh token leaked into cookie")
		}
	}
	rq2 := login(httptest.NewRequest("GET", "/", nil))
	for _, c := range wr.Result().Cookies() {
		rq2.AddCookie(c)
	}
	got, err := m.Read(rq2)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if got.Subject != "u-9" || got.AccessToken != "at" || got.Passport["email"] != "alice@x.co" || got.Passport["name"] != "Alice" {
		t.Fatalf("read session = %+v", got)
	}
	if len(got.Groups) != 1 || got.Groups[0] != "APP-ROLE-myapp-admin" {
		t.Fatalf("groups = %v", got.Groups)
	}
}

func TestManagerReadErrors(t *testing.T) {
	m := testManager(t, nil)
	if _, err := m.Read(httptest.NewRequest("GET", "/", nil)); !errors.Is(err, ErrNoSession) {
		t.Fatalf("want ErrNoSession, got %v", err)
	}
	rq := httptest.NewRequest("GET", "/", nil)
	rq.AddCookie(&http.Cookie{Name: "hog_session.0", Value: "@@@garbage@@@"})
	if _, err := m.Read(rq); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("want ErrInvalidSession, got %v", err)
	}
}

func TestManagerExpiredAndFingerprintMismatch(t *testing.T) {
	idt := &idp.Identity{Subject: "u-1"}
	tok := &idp.Tokens{AccessToken: "at"}

	mExp := testManager(t, func(c *Config) { c.TTL = -time.Minute })
	wr := httptest.NewRecorder()
	rq := login(httptest.NewRequest("GET", "/", nil))
	if err := mExp.Issue(wr, rq, idt, nil, tok); err != nil {
		t.Fatal(err)
	}
	rq2 := login(httptest.NewRequest("GET", "/", nil))
	for _, c := range wr.Result().Cookies() {
		rq2.AddCookie(c)
	}
	if _, err := mExp.Read(rq2); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("expired want ErrInvalidSession, got %v", err)
	}

	m := testManager(t, nil)
	wr2 := httptest.NewRecorder()
	rqA := login(httptest.NewRequest("GET", "/", nil))
	if err := m.Issue(wr2, rqA, idt, nil, tok); err != nil {
		t.Fatal(err)
	}
	rqB := httptest.NewRequest("GET", "/", nil)
	rqB.Header.Set("User-Agent", "curl/8")
	for _, c := range wr2.Result().Cookies() {
		rqB.AddCookie(c)
	}
	if _, err := m.Read(rqB); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("fingerprint mismatch want ErrInvalidSession, got %v", err)
	}
}

func TestManagerClear(t *testing.T) {
	m := testManager(t, nil)
	rq := httptest.NewRequest("GET", "/", nil)
	rq.AddCookie(&http.Cookie{Name: "hog_session.0", Value: "x"})
	wr := httptest.NewRecorder()
	m.Clear(wr, rq)
	cs := wr.Result().Cookies()
	if len(cs) != 1 || cs[0].MaxAge >= 0 {
		t.Fatalf("clear did not expire chunk: %+v", cs)
	}
}

func idpManager(t *testing.T, known []string) Manager {
	t.Helper()
	m, err := NewManager(Config{
		CookieName: "hog_session", Key: []byte(key32), TTL: time.Hour,
		FingerprintHeaders: []string{"User-Agent"}, KnownIdPs: known,
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func issueFrom(t *testing.T, m Manager, provider string) []*http.Cookie {
	t.Helper()
	wr := httptest.NewRecorder()
	rq := httptest.NewRequest("GET", "/", nil)
	rq.Header.Set("User-Agent", "UA")
	idt := &idp.Identity{Subject: "u-1", Provider: provider}
	tok := &idp.Tokens{AccessToken: "at", Expiry: time.Now().Add(time.Hour)}
	if err := m.Issue(wr, rq, idt, nil, tok); err != nil {
		t.Fatal(err)
	}
	return wr.Result().Cookies()
}

func readAll(m Manager, cookies []*http.Cookie) (*Session, error) {
	rq := httptest.NewRequest("GET", "/", nil)
	rq.Header.Set("User-Agent", "UA")
	for _, c := range cookies {
		rq.AddCookie(c)
	}
	return m.Read(rq)
}

func TestSessionRecordsIssuingIdP(t *testing.T) {
	m := idpManager(t, []string{"staff", "customers"})
	s, err := readAll(m, issueFrom(t, m, "customers"))
	if err != nil {
		t.Fatal(err)
	}
	if s.IdP != "customers" {
		t.Fatalf("Session.IdP = %q, want customers", s.IdP)
	}
	if p := s.Principal(); p.IdP != "customers" {
		t.Fatalf("Principal.IdP = %q, want customers", p.IdP)
	}
	if v := s.PublicView(); v.IdP != "customers" {
		t.Fatalf("PublicView.IdP = %q, want customers", v.IdP)
	}
}

func TestSessionFromRemovedIdPIsInvalid(t *testing.T) {
	issuer := idpManager(t, []string{"staff", "customers"})
	cookies := issueFrom(t, issuer, "customers")
	reader := idpManager(t, []string{"staff"}) // "customers" was removed from the config
	if _, err := readAll(reader, cookies); err != ErrInvalidSession {
		t.Fatalf("err = %v, want ErrInvalidSession", err)
	}
}

func TestSessionWithoutIdPAttributedToSoleIdP(t *testing.T) {
	legacy := idpManager(t, nil) // how a pre-multi-IdP build sealed it: no idp field
	cookies := issueFrom(t, legacy, "")
	sole := idpManager(t, []string{"corp"})
	s, err := readAll(sole, cookies)
	if err != nil {
		t.Fatal(err)
	}
	if s.IdP != "corp" {
		t.Fatalf("Session.IdP = %q, want corp", s.IdP)
	}
}

func TestSessionWithoutIdPRejectedWhenSeveralIdPs(t *testing.T) {
	legacy := idpManager(t, nil)
	cookies := issueFrom(t, legacy, "")
	several := idpManager(t, []string{"staff", "customers"})
	if _, err := readAll(several, cookies); err != ErrInvalidSession {
		t.Fatalf("err = %v, want ErrInvalidSession", err)
	}
}

func TestSessionIdPNotCheckedWithoutKnownIdPs(t *testing.T) {
	m := idpManager(t, nil)
	s, err := readAll(m, issueFrom(t, m, "anything"))
	if err != nil || s.IdP != "anything" {
		t.Fatalf("session = %+v, err = %v", s, err)
	}
}

func enforcingIdPManager(t *testing.T, known []string) Manager {
	t.Helper()
	m, err := NewManager(Config{
		CookieName: "hog_session", Key: []byte(key32), TTL: time.Hour,
		FingerprintHeaders: []string{"User-Agent"}, KnownIdPs: known, EnforceIdP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// With enforcement on and no IdP configured, a session that names an IdP names
// one the gateway does not vouch for.
func TestSessionNamingIdPRefusedWhenEnforcedAndNoneKnown(t *testing.T) {
	cookies := issueFrom(t, idpManager(t, []string{"a", "b"}), "b")
	if _, err := readAll(enforcingIdPManager(t, nil), cookies); err != ErrInvalidSession {
		t.Fatalf("err = %v, want ErrInvalidSession", err)
	}
}

// A session that never recorded an IdP keeps working on a gateway with none.
func TestSessionWithoutIdPAdmittedWhenEnforcedAndNoneKnown(t *testing.T) {
	cookies := issueFrom(t, idpManager(t, nil), "")
	s, err := readAll(enforcingIdPManager(t, nil), cookies)
	if err != nil {
		t.Fatal(err)
	}
	if s.IdP != "" {
		t.Fatalf("Session.IdP = %q, want it left empty", s.IdP)
	}
}

// Enforcement changes nothing when the known set is not empty.
func TestSessionEnforcedWithKnownIdPsUnchanged(t *testing.T) {
	m := enforcingIdPManager(t, []string{"a", "b"})
	if s, err := readAll(m, issueFrom(t, m, "b")); err != nil || s.IdP != "b" {
		t.Fatalf("session = %+v, err = %v", s, err)
	}
	if _, err := readAll(enforcingIdPManager(t, []string{"a"}), issueFrom(t, m, "b")); err != ErrInvalidSession {
		t.Fatalf("removed IdP: err = %v, want ErrInvalidSession", err)
	}
}
