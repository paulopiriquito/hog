package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/paulopiriquito/hog/v2/idp"
	"github.com/paulopiriquito/hog/v2/session"
)

// fakeIdP is a controllable idp.IdP test double.
type fakeIdP struct {
	pkce      bool
	exchID    *idp.Identity
	exchTok   *idp.Tokens
	exchErr   error
	userinfo  map[string]any
	uiErr     error
	lastVerif string
	lastNonce string
	authorize string // authorization endpoint; default https://idp.example/authorize
	verifyErr error  // VerifyAccessToken failure, to model "not my token"
}

func (f *fakeIdP) AuthCodeURL(state, nonce, codeVerifier string) string {
	q := url.Values{"state": {state}, "nonce": {nonce}}
	if f.pkce && codeVerifier != "" {
		q.Set("code_challenge", "challenge")
		q.Set("code_challenge_method", "S256")
	}
	return orDefault(f.authorize, "https://idp.example/authorize") + "?" + q.Encode()
}
func (f *fakeIdP) Exchange(ctx context.Context, code, codeVerifier, nonce string) (*idp.Tokens, *idp.Identity, error) {
	f.lastVerif, f.lastNonce = codeVerifier, nonce
	if f.exchErr != nil {
		return nil, nil, f.exchErr
	}
	return f.exchTok, f.exchID, nil
}
func (f *fakeIdP) Refresh(ctx context.Context, rt string) (*idp.Tokens, error) { return f.exchTok, nil }
func (f *fakeIdP) Verify(ctx context.Context, raw string) (*idp.Identity, error) {
	return f.exchID, nil
}
func (f *fakeIdP) VerifyAccessToken(ctx context.Context, raw string) (*idp.Identity, error) {
	if f.verifyErr != nil {
		return nil, f.verifyErr
	}
	return f.Verify(ctx, raw)
}
func (f *fakeIdP) LogoutURL(hint, redir string) (string, bool) { return "", false }
func (f *fakeIdP) UserInfo(ctx context.Context, at string) (map[string]any, error) {
	return f.userinfo, f.uiErr
}
func (f *fakeIdP) UsesPKCE() bool { return f.pkce }

func testHandlers(t *testing.T, f *fakeIdP, sessMut func(*session.Config)) (*Handlers, session.Manager, *session.Sealer) {
	t.Helper()
	sc := session.Config{
		CookieName: "hog_session", Key: []byte(key32), TTL: time.Hour,
		FingerprintHeaders: []string{"User-Agent"}, PassportClaims: []string{"email", "name"},
		InfoPath: "/auth/session", PostLogoutRedirect: "/bye",
	}
	if sessMut != nil {
		sessMut(&sc)
	}
	m, err := session.NewManager(sc)
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := session.NewSealer(sc.Key)
	if err != nil {
		t.Fatal(err)
	}
	idCfg := session.IdentityConfig{Claims: sc.PassportClaims, Groups: sc.Groups, UserInfo: "auto"}
	h := NewHandlers(f, m, sealer, Config{LoginPath: "/auth/login", LogoutPath: "/auth/logout"}, sc, idCfg)
	return h, m, sealer
}

func TestLoginSetsStateCookieAndRedirects(t *testing.T) {
	f := &fakeIdP{pkce: true}
	h, _, sealer := testHandlers(t, f, nil)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/auth/login?return_to=/app/x", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	h.Login(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	loc := rec.Header().Get("Location")
	u, _ := url.Parse(loc)
	if u.Query().Get("state") == "" || u.Query().Get("nonce") == "" || u.Query().Get("code_challenge") == "" {
		t.Fatalf("redirect missing params: %s", loc)
	}
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == loginCookieName(u.Query().Get("state")) {
			cookie = c
		}
	}
	if cookie == nil || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("login cookie wrong: %+v", cookie)
	}
	ls, err := openLoginState(sealer, cookie.Value)
	if err != nil || ls.ReturnTo != "/app/x" || ls.State != u.Query().Get("state") || ls.Verifier == "" {
		t.Fatalf("login state = %+v err=%v", ls, err)
	}
}

func TestLoginPKCEOffNoVerifier(t *testing.T) {
	f := &fakeIdP{pkce: false}
	h, _, sealer := testHandlers(t, f, nil)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/auth/login", nil)
	req.Header.Set("User-Agent", "UA")
	h.Login(rec, req)
	for _, c := range rec.Result().Cookies() {
		if strings.HasPrefix(c.Name, loginCookie+"_") {
			ls, _ := openLoginState(sealer, c.Value)
			if ls.Verifier != "" {
				t.Fatal("PKCE off: verifier must be empty")
			}
			if ls.ReturnTo != "/" {
				t.Fatalf("default returnTo = %q", ls.ReturnTo)
			}
		}
	}
	if strings.Contains(rec.Header().Get("Location"), "code_challenge") {
		t.Fatal("PKCE off: no challenge in redirect")
	}
}

func doLogin(t *testing.T, h *Handlers) []*http.Cookie {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/auth/login?return_to=/app/home", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	h.Login(rec, req)
	return rec.Result().Cookies()
}

func loginCookieValue(cookies []*http.Cookie) string {
	for _, c := range cookies {
		if strings.HasPrefix(c.Name, loginCookie+"_") {
			return c.Value
		}
	}
	return ""
}

func mustSealer(t *testing.T) *session.Sealer {
	t.Helper()
	s, err := session.NewSealer([]byte(key32))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestCallbackSuccess(t *testing.T) {
	f := &fakeIdP{pkce: true,
		exchID:  &idp.Identity{Subject: "u-1", Claims: map[string]any{"name": "Alice"}},
		exchTok: &idp.Tokens{AccessToken: "at", RefreshToken: "rt", Expiry: time.Now().Add(time.Hour)},
	}
	h, _, sealer := testHandlers(t, f, nil)
	cookies := doLogin(t, h)
	ls, _ := openLoginState(sealer, loginCookieValue(cookies))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/auth/callback?code=abc&state="+ls.State, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	h.Callback(rec, req)

	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/app/home" {
		t.Fatalf("status=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	var gotSession bool
	for _, c := range rec.Result().Cookies() {
		if strings.HasPrefix(c.Name, "hog_session") && c.MaxAge >= 0 {
			gotSession = true
		}
	}
	if !gotSession {
		t.Fatal("no session cookie written")
	}
	if f.lastVerif != ls.Verifier || f.lastNonce != ls.Nonce {
		t.Fatalf("exchange got verifier/nonce %q/%q", f.lastVerif, f.lastNonce)
	}
}

func TestCallbackStateMismatch(t *testing.T) {
	f := &fakeIdP{pkce: true, exchID: &idp.Identity{Subject: "u"}, exchTok: &idp.Tokens{AccessToken: "at"}}
	h, _, _ := testHandlers(t, f, nil)
	cookies := doLogin(t, h)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/auth/callback?code=abc&state=WRONG", nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	h.Callback(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("state mismatch status = %d, want 400", rec.Code)
	}
}

func TestCallbackNoLoginCookie(t *testing.T) {
	f := &fakeIdP{pkce: true}
	h, _, _ := testHandlers(t, f, nil)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/auth/callback?code=abc&state=x", nil)
	h.Callback(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("no login cookie status = %d, want 400", rec.Code)
	}
}

func TestCallbackFetchesUserInfoWhenNeeded(t *testing.T) {
	f := &fakeIdP{pkce: true,
		exchID:   &idp.Identity{Subject: "u-1", Claims: map[string]any{}},
		exchTok:  &idp.Tokens{AccessToken: "at", Expiry: time.Now().Add(time.Hour)},
		userinfo: map[string]any{"isMemberOf": []any{"cn=role-x,ou=applicationRole"}},
	}
	h, m, _ := testHandlers(t, f, func(sc *session.Config) {
		sc.Groups = &session.GroupsConfig{Source: "isMemberOf", Match: []string{"ou=applicationRole"}, Render: "cn", As: "groups"}
	})
	cookies := doLogin(t, h)
	ls, _ := openLoginState(mustSealer(t), loginCookieValue(cookies))
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/auth/callback?code=abc&state="+ls.State, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	h.Callback(rec, req)
	rq := httptest.NewRequest("GET", "/", nil)
	rq.Header.Set("User-Agent", "Mozilla/5.0")
	for _, c := range rec.Result().Cookies() {
		rq.AddCookie(c)
	}
	s, err := m.Read(rq)
	if err != nil || len(s.Groups) != 1 || s.Groups[0] != "role-x" {
		t.Fatalf("groups from userinfo = %+v err=%v", s, err)
	}
}

func TestLogout(t *testing.T) {
	f := &fakeIdP{pkce: true,
		exchID:  &idp.Identity{Subject: "u-1"},
		exchTok: &idp.Tokens{AccessToken: "at", Expiry: time.Now().Add(time.Hour)},
	}
	h, _, _ := testHandlers(t, f, nil)
	// establish a session via callback
	cookies := doLogin(t, h)
	ls, _ := openLoginState(mustSealer(t), loginCookieValue(cookies))
	rc := httptest.NewRecorder()
	cb := httptest.NewRequest("GET", "/auth/callback?code=abc&state="+ls.State, nil)
	cb.Header.Set("User-Agent", "Mozilla/5.0")
	for _, c := range cookies {
		cb.AddCookie(c)
	}
	h.Callback(rc, cb)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/auth/logout", nil)
	for _, c := range rc.Result().Cookies() {
		req.AddCookie(c)
	}
	h.Logout(rec, req)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/bye" {
		t.Fatalf("logout status=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	var cleared bool
	for _, c := range rec.Result().Cookies() {
		if strings.HasPrefix(c.Name, "hog_session") && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatal("session cookie not cleared on logout")
	}
}

func completeCallback(t *testing.T, h *Handlers, state string, cookies []*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/auth/callback?code=abc&state="+url.QueryEscape(state), nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	h.Callback(rec, req)
	return rec
}

func TestCallbackCompletesWhileAnotherSignInIsInFlight(t *testing.T) {
	f := &fakeIdP{pkce: true,
		exchID:  &idp.Identity{Subject: "u-1"},
		exchTok: &idp.Tokens{AccessToken: "at", Expiry: time.Now().Add(time.Hour)},
	}
	h, _, sealer := testHandlers(t, f, nil)
	first := doLogin(t, h)
	// A second sign-in starts before the first returns, e.g. a favicon request
	// or another tab. It must not overwrite the first one's state.
	second := doLogin(t, h)
	ls, _ := openLoginState(sealer, loginCookieValue(first))

	rec := completeCallback(t, h, ls.State, append(first, second...))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/app/home" {
		t.Fatalf("status=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == second[0].Name {
			t.Fatalf("callback touched the other sign-in's cookie: %+v", c)
		}
		if c.Name == first[0].Name && c.MaxAge >= 0 {
			t.Fatalf("callback left its own login cookie alive: %+v", c)
		}
	}
}

func TestCallbackReadsPlainLoginCookie(t *testing.T) {
	f := &fakeIdP{pkce: true,
		exchID:  &idp.Identity{Subject: "u-1"},
		exchTok: &idp.Tokens{AccessToken: "at", Expiry: time.Now().Add(time.Hour)},
	}
	h, _, sealer := testHandlers(t, f, nil)
	// Written by an instance from before sign-ins had their own cookie.
	sealed, err := sealLoginState(sealer, loginState{State: "st-1", Nonce: "n", Verifier: "v", ReturnTo: "/x"})
	if err != nil {
		t.Fatal(err)
	}
	rec := completeCallback(t, h, "st-1", []*http.Cookie{{Name: loginCookie, Value: sealed}})
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/x" {
		t.Fatalf("status=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	var expired bool
	for _, c := range rec.Result().Cookies() {
		if c.Name == loginCookie && c.MaxAge < 0 {
			expired = true
		}
	}
	if !expired {
		t.Fatal("plain login cookie not expired")
	}
}

func TestCallbackUnmatchedWithSessionGoesToApp(t *testing.T) {
	f := &fakeIdP{pkce: true,
		exchID:  &idp.Identity{Subject: "u-1"},
		exchTok: &idp.Tokens{AccessToken: "at", Expiry: time.Now().Add(time.Hour)},
	}
	h, _, sealer := testHandlers(t, f, nil)
	cookies := doLogin(t, h)
	ls, _ := openLoginState(sealer, loginCookieValue(cookies))
	signedIn := completeCallback(t, h, ls.State, cookies)
	var session []*http.Cookie
	for _, c := range signedIn.Result().Cookies() {
		if strings.HasPrefix(c.Name, "hog_session") && c.MaxAge >= 0 {
			session = append(session, c)
		}
	}

	for _, state := range []string{ls.State, "WRONG"} {
		f.exchID = nil
		rec := completeCallback(t, h, state, session)
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/" {
			t.Fatalf("state %q: status=%d loc=%q", state, rec.Code, rec.Header().Get("Location"))
		}
	}
	if rec := completeCallback(t, h, "WRONG", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("no session: status = %d, want 400", rec.Code)
	}
}

func TestLoginClearsLoginCookiesPastTheLimit(t *testing.T) {
	h, _, _ := testHandlers(t, &fakeIdP{pkce: true}, nil)
	req := httptest.NewRequest("GET", "/auth/login", nil)
	var stale []string
	for i := range maxLoginFlows {
		name := loginCookieName(string(rune('a' + i)))
		stale = append(stale, name)
		req.AddCookie(&http.Cookie{Name: name, Value: "x"})
	}
	rec := httptest.NewRecorder()
	h.Login(rec, req)

	expired := map[string]bool{}
	var issued int
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge < 0 {
			expired[c.Name] = true
		} else if strings.HasPrefix(c.Name, loginCookie+"_") {
			issued++
		}
	}
	for _, name := range stale {
		if !expired[name] {
			t.Fatalf("%s not expired; got %v", name, expired)
		}
	}
	if issued != 1 {
		t.Fatalf("issued %d login cookies, want 1", issued)
	}
}

func testHandlersSet(t *testing.T, entries []idp.Named) (*Handlers, session.Manager, *session.Sealer) {
	t.Helper()
	sc := session.Config{
		CookieName: "hog_session", Key: []byte(key32), TTL: time.Hour,
		FingerprintHeaders: []string{"User-Agent"}, PassportClaims: []string{"email", "name"},
		InfoPath: "/auth/session", PostLogoutRedirect: "/bye",
	}
	m, err := session.NewManager(sc)
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := session.NewSealer(sc.Key)
	if err != nil {
		t.Fatal(err)
	}
	set, err := idp.NewSet(entries, "")
	if err != nil {
		t.Fatal(err)
	}
	idCfg := session.IdentityConfig{Claims: sc.PassportClaims, UserInfo: "auto"}
	h := NewHandlersSet(set, m, sealer, Config{LoginPath: "/auth/login", LogoutPath: "/auth/logout"}, sc, idCfg)
	return h, m, sealer
}

func twoIdPs() (a, b *fakeIdP, entries []idp.Named) {
	a = &fakeIdP{pkce: true, authorize: "https://a.example/authorize",
		exchID:  &idp.Identity{Subject: "u-a", Claims: map[string]any{"email": "a@x.co"}},
		exchTok: &idp.Tokens{AccessToken: "at-a", Expiry: time.Now().Add(time.Hour)}}
	b = &fakeIdP{pkce: true, authorize: "https://b.example/authorize",
		exchID:  &idp.Identity{Subject: "u-b", Claims: map[string]any{"email": "b@x.co"}},
		exchTok: &idp.Tokens{AccessToken: "at-b", Expiry: time.Now().Add(time.Hour)}}
	return a, b, []idp.Named{{Name: "a", IdP: a}, {Name: "b", IdP: b}}
}

// startLogin calls the login endpoint and returns the redirect target, the
// state it issued and that sign-in's login cookie.
func startLogin(t *testing.T, h *Handlers, target string) (loc *url.URL, state string, cookie *http.Cookie) {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", target, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	h.Login(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("login status = %d, want 302 (body %q)", rec.Code, rec.Body.String())
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	state = loc.Query().Get("state")
	for _, c := range rec.Result().Cookies() {
		if c.Name == loginCookieName(state) {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("login cookie not set")
	}
	return loc, state, cookie
}

func callbackRequest(path, state string, cookie *http.Cookie) *http.Request {
	req := httptest.NewRequest("GET", path+"?code=the-code&state="+url.QueryEscape(state), nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.AddCookie(cookie)
	return req
}

func TestLoginSelectsIdPByQuery(t *testing.T) {
	_, _, entries := twoIdPs()
	h, _, sealer := testHandlersSet(t, entries)
	loc, _, cookie := startLogin(t, h, "/auth/login?idp=b&return_to=/app")
	if loc.Host != "b.example" {
		t.Fatalf("redirected to %s, want b.example", loc.Host)
	}
	ls, err := openLoginState(sealer, cookie.Value)
	if err != nil || ls.IdP != "b" || ls.ReturnTo != "/app" {
		t.Fatalf("login state = %+v err=%v", ls, err)
	}
}

func TestLoginDefaultsToFirstIdP(t *testing.T) {
	_, _, entries := twoIdPs()
	h, _, sealer := testHandlersSet(t, entries)
	loc, _, cookie := startLogin(t, h, "/auth/login")
	if loc.Host != "a.example" {
		t.Fatalf("redirected to %s, want a.example", loc.Host)
	}
	if ls, err := openLoginState(sealer, cookie.Value); err != nil || ls.IdP != "a" {
		t.Fatalf("login state = %+v err=%v", ls, err)
	}
}

func TestLoginUnknownIdPIs400(t *testing.T) {
	_, _, entries := twoIdPs()
	h, _, _ := testHandlersSet(t, entries)
	rec := httptest.NewRecorder()
	h.Login(rec, httptest.NewRequest("GET", "/auth/login?idp=nope", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatal("no login cookie may be set for an unknown IdP")
	}
}

func TestCallbackRecordsIdPInSession(t *testing.T) {
	_, b, entries := twoIdPs()
	h, m, _ := testHandlersSet(t, entries)
	_, state, cookie := startLogin(t, h, "/auth/login?idp=b")

	rec := httptest.NewRecorder()
	h.CallbackFor("b")(rec, callbackRequest("/auth/callback/b", state, cookie))
	if rec.Code != http.StatusFound {
		t.Fatalf("callback status = %d, want 302 (body %q)", rec.Code, rec.Body.String())
	}
	if b.lastNonce == "" {
		t.Fatal("the code was not exchanged at IdP b")
	}
	read := httptest.NewRequest("GET", "/", nil)
	read.Header.Set("User-Agent", "Mozilla/5.0")
	for _, c := range rec.Result().Cookies() {
		read.AddCookie(c)
	}
	s, err := m.Read(read)
	if err != nil {
		t.Fatal(err)
	}
	if s.IdP != "b" || s.Subject != "u-b" {
		t.Fatalf("session = %+v, want u-b from b", s)
	}
}

// A sign-in started against one IdP must never be redeemed at another IdP's
// callback: that would send provider A's authorization code to provider B.
func TestCallbackRejectsStateFromAnotherIdP(t *testing.T) {
	a, b, entries := twoIdPs()
	h, _, _ := testHandlersSet(t, entries)
	_, state, cookie := startLogin(t, h, "/auth/login?idp=a")

	rec := httptest.NewRecorder()
	h.CallbackFor("b")(rec, callbackRequest("/auth/callback/b", state, cookie))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	if a.lastNonce != "" || b.lastNonce != "" {
		t.Fatal("no code exchange may happen on a mismatched callback")
	}
}

// The single-IdP entry points keep working unchanged.
func TestSingleIdPCallbackStillCompletes(t *testing.T) {
	f := &fakeIdP{pkce: true,
		exchID:  &idp.Identity{Subject: "u-1", Claims: map[string]any{"email": "a@b.co"}},
		exchTok: &idp.Tokens{AccessToken: "at", Expiry: time.Now().Add(time.Hour)}}
	h, _, _ := testHandlers(t, f, nil)
	_, state, cookie := startLogin(t, h, "/auth/login")
	rec := httptest.NewRecorder()
	h.Callback(rec, callbackRequest("/auth/callback", state, cookie))
	if rec.Code != http.StatusFound {
		t.Fatalf("callback status = %d, want 302 (body %q)", rec.Code, rec.Body.String())
	}
}

// verifyOnlyIdP is a fakeIdP that can verify tokens but never start a login.
type verifyOnlyIdP struct{ *fakeIdP }

func (verifyOnlyIdP) VerificationOnly() bool { return true }

// legacyLogin builds the state and login cookie of a sign-in sealed before
// sign-ins recorded their IdP.
func legacyLogin(t *testing.T, sealer *session.Sealer) (string, *http.Cookie) {
	t.Helper()
	const state = "legacy-state"
	sealed, err := sealLoginState(sealer, loginState{State: state, Nonce: "legacy-nonce", ReturnTo: "/"})
	if err != nil {
		t.Fatal(err)
	}
	return state, &http.Cookie{Name: loginCookieName(state), Value: sealed}
}

// oneLoginIdP is a set with login-capable "a" and verification-only "api".
func oneLoginIdP() (a, api *fakeIdP, entries []idp.Named) {
	a, api, _ = twoIdPs()
	return a, api, []idp.Named{{Name: "a", IdP: a}, {Name: "api", IdP: verifyOnlyIdP{api}}}
}

func issuedSession(rec *httptest.ResponseRecorder) bool {
	for _, c := range rec.Result().Cookies() {
		if strings.HasPrefix(c.Name, "hog_session") && c.MaxAge >= 0 {
			return true
		}
	}
	return false
}

// State naming no IdP cannot say which of two providers its code belongs to.
// The empty callback name must not slip past that rule.
func TestCallbackRejectsLegacyStateWithSeveralLoginIdPs(t *testing.T) {
	for _, name := range []string{"a", ""} {
		t.Run("callback "+name, func(t *testing.T) {
			a, b, entries := twoIdPs()
			h, _, sealer := testHandlersSet(t, entries)
			state, cookie := legacyLogin(t, sealer)

			rec := httptest.NewRecorder()
			h.CallbackFor(name)(rec, callbackRequest("/auth/callback/a", state, cookie))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", rec.Code)
			}
			if a.lastNonce != "" || b.lastNonce != "" {
				t.Fatal("no code exchange may happen on ambiguous legacy state")
			}
		})
	}
}

func TestCallbackAcceptsLegacyStateWithOneLoginIdP(t *testing.T) {
	_, _, entries := oneLoginIdP()
	h, _, sealer := testHandlersSet(t, entries)
	state, cookie := legacyLogin(t, sealer)

	rec := httptest.NewRecorder()
	h.CallbackFor("a")(rec, callbackRequest("/auth/callback/a", state, cookie))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302 (body %q)", rec.Code, rec.Body.String())
	}
	if !issuedSession(rec) {
		t.Fatal("no session cookie written")
	}
}

func TestCallbackForNonLoginIdPIs400(t *testing.T) {
	for _, name := range []string{"nope", "api"} {
		t.Run(name, func(t *testing.T) {
			a, api, entries := oneLoginIdP()
			h, _, sealer := testHandlersSet(t, entries)
			state, cookie := legacyLogin(t, sealer)

			rec := httptest.NewRecorder()
			h.CallbackFor(name)(rec, callbackRequest("/auth/callback/"+name, state, cookie))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", rec.Code)
			}
			if body := rec.Body.String(); !strings.Contains(body, "unknown identity provider") {
				t.Fatalf("body = %q, want the unknown identity provider rejection", body)
			}
			if a.lastNonce != "" || api.lastNonce != "" {
				t.Fatal("no code exchange may happen")
			}
		})
	}
}

func TestLoginVerificationOnlyIdPIs400(t *testing.T) {
	_, _, entries := oneLoginIdP()
	h, _, _ := testHandlersSet(t, entries)
	rec := httptest.NewRecorder()
	h.Login(rec, httptest.NewRequest("GET", "/auth/login?idp=api", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatal("no login cookie may be set for a verification-only IdP")
	}
}

func TestCallbackIncompleteExchangeIs502(t *testing.T) {
	for name, breakFake := range map[string]func(*fakeIdP){
		"nil identity": func(f *fakeIdP) { f.exchID = nil },
		"nil tokens":   func(f *fakeIdP) { f.exchTok = nil },
	} {
		t.Run(name, func(t *testing.T) {
			a, _, entries := twoIdPs()
			breakFake(a)
			h, _, _ := testHandlersSet(t, entries)
			_, state, cookie := startLogin(t, h, "/auth/login?idp=a")

			rec := httptest.NewRecorder()
			h.CallbackFor("a")(rec, callbackRequest("/auth/callback/a", state, cookie))
			if rec.Code != http.StatusBadGateway {
				t.Fatalf("status = %d, want 502", rec.Code)
			}
			if issuedSession(rec) {
				t.Fatal("no session may be issued")
			}
		})
	}
}

func TestCallbackDoesNotMutateConnectorIdentity(t *testing.T) {
	a, _, entries := twoIdPs()
	h, _, _ := testHandlersSet(t, entries)
	_, state, cookie := startLogin(t, h, "/auth/login?idp=a")

	rec := httptest.NewRecorder()
	h.CallbackFor("a")(rec, callbackRequest("/auth/callback/a", state, cookie))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302 (body %q)", rec.Code, rec.Body.String())
	}
	if a.exchID.Provider != "" {
		t.Fatalf("connector identity mutated: Provider = %q", a.exchID.Provider)
	}
}
