package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/paulopiriquito/hog/v2/auth"
	"github.com/paulopiriquito/hog/v2/chain"
	"github.com/paulopiriquito/hog/v2/config"
	"github.com/paulopiriquito/hog/v2/idp"
	"github.com/paulopiriquito/hog/v2/registry"
	"github.com/paulopiriquito/hog/v2/session"
	"github.com/paulopiriquito/hog/v2/terminal"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestParse(t *testing.T) {
	rs, err := config.DecodeAll([]byte(`
kind: Gateway
metadata: { name: hog }
spec: { listen: ":9999" }
---
kind: Route
metadata: { name: hc, labels: { tier: system } }
spec: { match: /health, handler: { type: health } }
---
kind: RouteGroup
metadata: { name: g }
spec: { selector: { matchLabels: { tier: system } }, access: { auth: required } }
---
kind: RequestPlugin
metadata: { name: rp1 }
spec: { type: tap, selector: { matchLabels: { tier: system } }, config: {} }
---
kind: ResponsePlugin
metadata: { name: sp1 }
spec: { type: shape, selector: {}, config: {} }
`))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Parse(rs)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.Gateway.Listen != ":9999" {
		t.Fatalf("listen = %q", cfg.Gateway.Listen)
	}
	if len(cfg.Routes) != 1 || len(cfg.Groups) != 1 {
		t.Fatalf("routes=%d groups=%d", len(cfg.Routes), len(cfg.Groups))
	}
	if len(cfg.RequestPlugins) != 1 || cfg.RequestPlugins[0].Type != "tap" {
		t.Fatalf("request plugins = %+v", cfg.RequestPlugins)
	}
	if len(cfg.ResponsePlugins) != 1 || cfg.ResponsePlugins[0].Order != 4 {
		t.Fatalf("response plugin order = %+v (want document index 4)", cfg.ResponsePlugins)
	}
}

func TestParseRequiresGateway(t *testing.T) {
	rs := mustDecode(t, "kind: Route\nmetadata: {name: r}\nspec: {match: /x, handler: {type: health}}\n")
	if _, err := Parse(rs); err == nil {
		t.Fatal("want error when no Gateway resource present")
	}
}

func TestParseRejectsDuplicateGateway(t *testing.T) {
	rs := mustDecode(t, "kind: Gateway\nmetadata: {name: g1}\nspec: {}\n---\nkind: Gateway\nmetadata: {name: g2}\nspec: {}\n")
	if _, err := Parse(rs); err == nil {
		t.Fatal("want error on duplicate Gateway")
	}
}

func TestBuildWiresSelectorsAndSlots(t *testing.T) {
	reg := registry.New()
	terminal.Register(reg)

	// Fake request-plugin: records that it ran (request side).
	var ran []string
	reg.Register("RequestPlugin", "tap", func(string, registry.RawConfig) (any, error) {
		return chain.Func(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if w.Header().Get("X-Request-Id") == "" {
					t.Error("skeleton (request-id) must run before request-plugins")
				}
				ran = append(ran, "tap")
				next.ServeHTTP(w, r)
			})
		}), nil
	})
	// Fake response-plugin: wraps the body.
	reg.Register("ResponsePlugin", "shape", func(string, registry.RawConfig) (any, error) {
		return chain.Func(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				buf := chain.NewBuffer(w)
				next.ServeHTTP(buf, r)
				w.WriteHeader(buf.Status())
				io.WriteString(w, "["+string(buf.Body())+"]")
			})
		}), nil
	})

	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec: {}
---
kind: Route
metadata: { name: hc, labels: { tier: system } }
spec: { match: /health, handler: { type: health } }
---
kind: RequestPlugin
metadata: { name: rp }
spec: { type: tap, selector: { matchLabels: { tier: system } } }
---
kind: ResponsePlugin
metadata: { name: sp }
spec: { type: shape, selector: {} }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	rec := httptest.NewRecorder()
	a.Handler.ServeHTTP(rec, httptest.NewRequest("GET", "/health", nil))

	if rec.Code != 200 {
		t.Fatalf("status = %d", rec.Code)
	}
	if strings.Join(ran, ",") != "tap" {
		t.Fatalf("request plugin did not run: %v", ran)
	}
	if rec.Body.String() != `[{"status":"ok"}]` {
		t.Fatalf("response plugin did not shape body: %q", rec.Body.String())
	}
	if rec.Header().Get("X-Request-Id") == "" {
		t.Fatal("built-in skeleton (request-id) did not run")
	}
}

func TestBuildRejectsDuplicateMatch(t *testing.T) {
	reg := registry.New()
	terminal.Register(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec: {}
---
kind: Route
metadata: { name: a }
spec: { match: /dup, handler: { type: health } }
---
kind: Route
metadata: { name: b }
spec: { match: /dup, handler: { type: health } }
`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Build(cfg, reg, nil); err == nil {
		t.Fatal("want error on duplicate route match")
	}
}

func mustDecode(t *testing.T, s string) []config.Resource {
	t.Helper()
	rs, err := config.DecodeAll([]byte(s))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	return rs
}

func TestBuildInstantiatesSingleIdP(t *testing.T) {
	reg := registry.New()
	terminal.Register(reg)
	idp.Register(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec: {}
---
kind: IdP
metadata: { name: corp }
spec: { type: oidc, issuer: `+fakeIssuer(t)+`, clientID: c, clientSecret: s, redirectURL: https://app/cb }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if a.IdP == nil {
		t.Fatal("App.IdP not set")
	}
}

func registerEchoIdP(reg *registry.Registry) {
	reg.Register(config.KindTerminalHandler, "echo-idp", func(string, registry.RawConfig) (any, error) {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, r.Header.Get("X-User-Id")+"|"+r.Header.Get("X-User-Idp"))
		}), nil
	})
}

// twoIdPGateway returns a session-enabled config with IdPs "a" and "b".
func twoIdPGateway(issA, issB, authBlock string) string {
	return `
kind: Gateway
metadata: { name: hog }
spec:
  session:
    key: "` + testKey + `"
` + authBlock + `
---
kind: IdP
metadata: { name: a }
spec: { type: oidc, issuer: ` + issA + `, clientID: c, clientSecret: s, redirectURL: https://app.example/auth/callback/a }
---
kind: IdP
metadata: { name: b }
spec: { type: oidc, issuer: ` + issB + `, clientID: c, clientSecret: s, redirectURL: https://app.example/auth/callback/b }
`
}

func loginRedirect(t *testing.T, a *App, target string) (int, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", target, nil)
	req.Header.Set("User-Agent", "UA")
	a.Handler.ServeHTTP(rec, req)
	return rec.Code, rec.Header().Get("Location")
}

func TestBuildAcceptsSeveralIdPs(t *testing.T) {
	reg := registry.New()
	terminal.Register(reg)
	idp.Register(reg)
	issA, issB := fakeIssuer(t), fakeIssuer(t)
	cfg, err := Parse(mustDecode(t, twoIdPGateway(issA, issB, "")))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if a.IdPs == nil || a.IdPs.Len() != 2 {
		t.Fatalf("App.IdPs = %v, want two IdPs", a.IdPs)
	}
	if a.IdP == nil {
		t.Fatal("App.IdP (the default IdP) not set")
	}
	if code, loc := loginRedirect(t, a, "/auth/login"); code != http.StatusFound || !strings.HasPrefix(loc, issA) {
		t.Fatalf("/auth/login → %d %s, want a redirect to IdP a (%s)", code, loc, issA)
	}
	if code, loc := loginRedirect(t, a, "/auth/login?idp=b"); code != http.StatusFound || !strings.HasPrefix(loc, issB) {
		t.Fatalf("/auth/login?idp=b → %d %s, want a redirect to IdP b (%s)", code, loc, issB)
	}
	if code, _ := loginRedirect(t, a, "/auth/login?idp=nope"); code != http.StatusBadRequest {
		t.Fatalf("/auth/login?idp=nope → %d, want 400", code)
	}
	// Each IdP's callback is mounted at its own redirectURL path: without a
	// login cookie it answers 400, never 404.
	for _, p := range []string{"/auth/callback/a", "/auth/callback/b"} {
		rec := httptest.NewRecorder()
		a.Handler.ServeHTTP(rec, httptest.NewRequest("GET", p+"?state=x&code=y", nil))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s → %d, want 400 (mounted, no login cookie)", p, rec.Code)
		}
	}
}

func TestBuildDefaultIdP(t *testing.T) {
	reg := registry.New()
	terminal.Register(reg)
	idp.Register(reg)
	issA, issB := fakeIssuer(t), fakeIssuer(t)
	cfg, err := Parse(mustDecode(t, twoIdPGateway(issA, issB, "  auth: { defaultIdP: b }")))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if code, loc := loginRedirect(t, a, "/auth/login"); code != http.StatusFound || !strings.HasPrefix(loc, issB) {
		t.Fatalf("/auth/login → %d %s, want the default IdP b (%s)", code, loc, issB)
	}

	cfg, err = Parse(mustDecode(t, twoIdPGateway(issA, issB, "  auth: { defaultIdP: nope }")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Build(cfg, reg, nil); err == nil || !strings.Contains(err.Error(), "defaultIdP") {
		t.Fatalf("Build err = %v, want an unknown-defaultIdP error", err)
	}
}

func TestBuildRejectsDuplicateIdPName(t *testing.T) {
	reg := registry.New()
	terminal.Register(reg)
	idp.Register(reg)
	iss := fakeIssuer(t)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec: {}
---
kind: IdP
metadata: { name: corp }
spec: { type: oidc, issuer: `+iss+`, clientID: c, clientSecret: s, redirectURL: https://app/cb/1 }
---
kind: IdP
metadata: { name: corp }
spec: { type: oidc, issuer: `+iss+`, clientID: d, clientSecret: s, redirectURL: https://app/cb/2 }
`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Build(cfg, reg, nil); err == nil || !strings.Contains(err.Error(), "duplicate IdP name") {
		t.Fatalf("Build err = %v, want a duplicate-name error", err)
	}
}

func TestBuildRejectsSharedCallbackPath(t *testing.T) {
	reg := registry.New()
	terminal.Register(reg)
	idp.Register(reg)
	issA, issB := fakeIssuer(t), fakeIssuer(t)
	shared := strings.ReplaceAll(twoIdPGateway(issA, issB, ""), "/auth/callback/a", "/auth/callback/b")
	cfg, err := Parse(mustDecode(t, shared))
	if err != nil {
		t.Fatal(err)
	}
	_, err = Build(cfg, reg, nil)
	if err == nil || !strings.Contains(err.Error(), "callback path") {
		t.Fatalf("Build err = %v, want a shared-callback-path error", err)
	}
}

func TestBuildBearerRoutedToIssuingIdP(t *testing.T) {
	reg := registry.New()
	registerEchoIdP(reg)
	idp.Register(reg)
	issA, _ := newBearerIdP(t, "c")
	issB, signB := newBearerIdP(t, "c")
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec:
  identity: { claims: [], userInfo: never }
---
kind: IdP
metadata: { name: a }
spec: { type: oidc, issuer: `+issA+`, clientID: c, clientSecret: s, redirectURL: https://app/cb/a }
---
kind: IdP
metadata: { name: b }
spec: { type: oidc, issuer: `+issB+`, clientID: c, clientSecret: s, redirectURL: https://app/cb/b }
---
kind: Policy
metadata: { name: from-a }
spec: { require: { idp: [a] } }
---
kind: Route
metadata: { name: api }
spec: { match: /api/, type: service, handler: { type: echo-idp } }
---
kind: Route
metadata: { name: a-only }
spec: { match: /a-only/, type: service, handler: { type: echo-idp }, access: { authorize: [from-a] } }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	get := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("Authorization", "Bearer "+signB(nil))
		a.Handler.ServeHTTP(rec, req)
		return rec
	}
	if rec := get("/api/"); rec.Code != http.StatusOK || rec.Body.String() != "user-123|b" {
		t.Fatalf("/api/ → %d %q, want 200 user-123|b", rec.Code, rec.Body.String())
	}
	if rec := get("/a-only/"); rec.Code != http.StatusForbidden {
		t.Fatalf("/a-only/ with a token from b → %d, want 403", rec.Code)
	}
}

func TestBuildRejectsPolicyNamingUnknownIdP(t *testing.T) {
	reg := registry.New()
	terminal.Register(reg)
	idp.Register(reg)
	cfg, err := Parse(mustDecode(t, twoIdPGateway(fakeIssuer(t), fakeIssuer(t), "")+`---
kind: Policy
metadata: { name: from-c }
spec: { require: { idp: [a, c] } }
`))
	if err != nil {
		t.Fatal(err)
	}
	_, err = Build(cfg, reg, nil)
	want := `policy "from-c": require.idp names "c", which is not a configured IdP (configured: a, b)`
	if err == nil || err.Error() != want {
		t.Fatalf("Build err = %v, want %s", err, want)
	}
}

func TestBuildRejectsPolicyRequiringIdPWithoutAny(t *testing.T) {
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec: {}
---
kind: Policy
metadata: { name: from-a }
spec: { require: { idp: [a] } }
`))
	if err != nil {
		t.Fatal(err)
	}
	_, err = Build(cfg, registry.New(), nil)
	want := `policy "from-a": require.idp names "a", which is not a configured IdP (configured: none)`
	if err == nil || err.Error() != want {
		t.Fatalf("Build err = %v, want %s", err, want)
	}
}

func TestBuildSessionNeedsALoginCapableIdP(t *testing.T) {
	reg := registry.New()
	terminal.Register(reg)
	idp.Register(reg)
	issA, issB := fakeIssuer(t), fakeIssuer(t)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec:
  session:
    key: "`+testKey+`"
---
kind: IdP
metadata: { name: a }
spec: { type: oidc, verificationOnly: true, issuer: `+issA+`, clientID: c }
---
kind: IdP
metadata: { name: b }
spec: { type: oidc, verificationOnly: true, issuer: `+issB+`, clientID: c }
`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Build(cfg, reg, nil); err == nil || !strings.Contains(err.Error(), "verificationOnly") {
		t.Fatalf("Build err = %v, want the verificationOnly+session refusal", err)
	}
}

// A verification-only IdP may sit beside a login-capable one: the session is
// served by the latter, the former only verifies Bearer tokens.
func TestBuildVerificationOnlyBesideLoginIdP(t *testing.T) {
	reg := registry.New()
	terminal.Register(reg)
	idp.Register(reg)
	issA, issB := fakeIssuer(t), fakeIssuer(t)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec:
  session:
    key: "`+testKey+`"
---
kind: IdP
metadata: { name: partners }
spec: { type: oidc, verificationOnly: true, issuer: `+issA+`, clientID: c }
---
kind: IdP
metadata: { name: staff }
spec: { type: oidc, issuer: `+issB+`, clientID: c, clientSecret: s, redirectURL: https://app.example/auth/callback }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if code, loc := loginRedirect(t, a, "/auth/login"); code != http.StatusFound || !strings.HasPrefix(loc, issB) {
		t.Fatalf("/auth/login → %d %s, want the only login-capable IdP (%s)", code, loc, issB)
	}
	if code, _ := loginRedirect(t, a, "/auth/login?idp=partners"); code != http.StatusBadRequest {
		t.Fatalf("/auth/login?idp=partners → %d, want 400", code)
	}
}

func TestParseRejectsUnknownKind(t *testing.T) {
	rs := mustDecode(t, "kind: Gateway\nmetadata: {name: hog}\nspec: {}\n---\nkind: Wat\nmetadata: {name: x}\nspec: {}\n")
	if _, err := Parse(rs); err == nil {
		t.Fatal("want error for unknown resource kind")
	}
}

func TestParseTelemetryDefaultsWhenAbsent(t *testing.T) {
	cfg, err := Parse(mustDecode(t, "kind: Gateway\nmetadata: {name: hog}\nspec: {}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Telemetry.Service.Name != "hog" || cfg.Telemetry.LogLevel != "info" {
		t.Fatalf("telemetry defaults = %+v", cfg.Telemetry)
	}
}

func TestParseTelemetryResource(t *testing.T) {
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec: {}
---
kind: Telemetry
metadata: { name: t }
spec:
  service: { name: edge }
  accessLog: { properties: [method, session_id] }
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Telemetry.Service.Name != "edge" {
		t.Fatalf("service = %q", cfg.Telemetry.Service.Name)
	}
	if len(cfg.Telemetry.AccessLog.Properties) != 2 {
		t.Fatalf("properties = %v", cfg.Telemetry.AccessLog.Properties)
	}
}

func TestParseRejectsDuplicateTelemetry(t *testing.T) {
	_, err := Parse(mustDecode(t, "kind: Gateway\nmetadata: {name: hog}\nspec: {}\n---\nkind: Telemetry\nmetadata: {name: a}\nspec: {service: {name: x}}\n---\nkind: Telemetry\nmetadata: {name: b}\nspec: {service: {name: y}}\n"))
	if err == nil {
		t.Fatal("want error on duplicate Telemetry")
	}
}

func TestParseRejectsTelemetryMissingService(t *testing.T) {
	_, err := Parse(mustDecode(t, "kind: Gateway\nmetadata: {name: hog}\nspec: {}\n---\nkind: Telemetry\nmetadata: {name: a}\nspec: {logLevel: info}\n"))
	if err == nil {
		t.Fatal("want error when service.name missing")
	}
}

func TestBuildConstructsSessionManager(t *testing.T) {
	reg := registry.New()
	terminal.Register(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec:
  session:
    key: "0123456789abcdef0123456789abcdef"
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if a.Session == nil {
		t.Fatal("App.Session not constructed")
	}
}

func TestBuildNoSessionBlockLeavesNilManager(t *testing.T) {
	reg := registry.New()
	terminal.Register(reg)
	cfg, err := Parse(mustDecode(t, "kind: Gateway\nmetadata: {name: hog}\nspec: {}\n"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if a.Session != nil {
		t.Fatal("expected nil Session manager when no session block")
	}
}

func TestBuildFailsFastOnBadSessionKey(t *testing.T) {
	reg := registry.New()
	terminal.Register(reg)
	cfg, err := Parse(mustDecode(t, "kind: Gateway\nmetadata: {name: hog}\nspec:\n  session:\n    key: short\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Build(cfg, reg, nil); err == nil {
		t.Fatal("want fail-fast on bad session key")
	}
}

func TestBuildMountsAuthEndpoints(t *testing.T) {
	reg := registry.New()
	terminal.Register(reg)
	idp.Register(reg)
	iss := fakeIssuer(t)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec:
  session:
    key: "0123456789abcdef0123456789abcdef"
---
kind: IdP
metadata: { name: corp }
spec: { type: oidc, issuer: `+iss+`, clientID: c, clientSecret: s, redirectURL: https://app.example/auth/callback }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/auth/login", nil)
	req.Header.Set("User-Agent", "UA")
	a.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("/auth/login status = %d, want 302", rec.Code)
	}
	rec2 := httptest.NewRecorder()
	a.Handler.ServeHTTP(rec2, httptest.NewRequest("GET", "/auth/session", nil))
	if rec2.Code == http.StatusNotFound {
		t.Fatal("/auth/session not mounted")
	}
}

// Logout is POST-only (state-changing) and same-origin (via the gateway-wide
// security stage): a GET is 405, a cross-origin POST is 403, a same-origin/
// non-browser POST proceeds. This closes cross-site forced-logout.
func TestBuildLogoutRequiresPostSameOrigin(t *testing.T) {
	reg := registry.New()
	terminal.Register(reg)
	idp.Register(reg)
	iss := fakeIssuer(t)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec:
  session:
    key: "0123456789abcdef0123456789abcdef"
---
kind: IdP
metadata: { name: corp }
spec: { type: oidc, issuer: `+iss+`, clientID: c, clientSecret: s, redirectURL: https://app.example/auth/callback }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	// GET is rejected by the mux (method-restricted route) with 405.
	rec := httptest.NewRecorder()
	a.Handler.ServeHTTP(rec, httptest.NewRequest("GET", "/auth/logout", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /auth/logout = %d, want 405", rec.Code)
	}

	// A cross-origin POST is rejected by the security stage's CSRF check.
	recX := httptest.NewRecorder()
	reqX := httptest.NewRequest("POST", "/auth/logout", nil)
	reqX.Header.Set("Sec-Fetch-Site", "cross-site")
	a.Handler.ServeHTTP(recX, reqX)
	if recX.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST /auth/logout = %d, want 403", recX.Code)
	}

	// A same-origin / non-browser POST (no Sec-Fetch-Site) proceeds to the handler,
	// which clears the session and redirects to the post-logout page.
	recOK := httptest.NewRecorder()
	a.Handler.ServeHTTP(recOK, httptest.NewRequest("POST", "/auth/logout", nil))
	if recOK.Code != http.StatusFound {
		t.Fatalf("same-origin POST /auth/logout = %d, want 302", recOK.Code)
	}
}

func TestBuildNoAuthEndpointsWithoutSession(t *testing.T) {
	reg := registry.New()
	terminal.Register(reg)
	idp.Register(reg)
	iss := fakeIssuer(t)
	cfg, _ := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec: {}
---
kind: IdP
metadata: { name: corp }
spec: { type: oidc, issuer: `+iss+`, clientID: c, clientSecret: s, redirectURL: https://app.example/auth/callback }
`))
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	a.Handler.ServeHTTP(rec, httptest.NewRequest("GET", "/auth/login", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("/auth/login without session should be 404, got %d", rec.Code)
	}
}

// registerEcho registers a terminal that writes the projected X-User-Id + X-User-Groups,
// so a test can observe what the projection gate injected onto the backend-bound request.
func registerEcho(reg *registry.Registry) {
	reg.Register(config.KindTerminalHandler, "echo-user", func(string, registry.RawConfig) (any, error) {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, r.Header.Get("X-User-Id")+"|"+r.Header.Get("X-User-Groups"))
		}), nil
	})
}

func mintSessionCookie(t *testing.T, key string) []*http.Cookie {
	t.Helper()
	m, err := session.NewManager(session.Config{
		CookieName: "hog_session", Key: []byte(key), TTL: time.Hour,
		FingerprintHeaders: []string{"User-Agent"}, PassportClaims: []string{"email"},
		Groups: &session.GroupsConfig{Source: "isMemberOf", Match: []string{"ou=applicationRole"}, Render: "cn", As: "groups"},
	})
	if err != nil {
		t.Fatal(err)
	}
	wr := httptest.NewRecorder()
	rq := httptest.NewRequest("GET", "/", nil)
	rq.Header.Set("User-Agent", "UA")
	ui := map[string]any{"email": "a@b.co", "isMemberOf": []any{"cn=admins,ou=applicationRole"}}
	if err := m.Issue(wr, rq, &idp.Identity{Subject: "u-1"}, ui, &idp.Tokens{AccessToken: "at", Expiry: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	return wr.Result().Cookies()
}

const testKey = "0123456789abcdef0123456789abcdef"

func TestEnforcementAppRedirectsUnauth(t *testing.T) {
	reg := registry.New()
	registerEcho(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec:
  session: { key: "`+testKey+`" }
---
kind: Route
metadata: { name: spa, labels: { x: y } }
spec:
  match: /app/
  type: app
  handler: { type: echo-user }
  access: { auth: required }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	a.Handler.ServeHTTP(rec, httptest.NewRequest("GET", "/app/", nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	if rec.Header().Get("Location") != "/auth/login?return_to=%2Fapp%2F" {
		t.Fatalf("location = %q", rec.Header().Get("Location"))
	}
}

func TestEnforcementServiceUnauth401(t *testing.T) {
	reg := registry.New()
	registerEcho(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec:
  session: { key: "`+testKey+`" }
---
kind: Route
metadata: { name: api }
spec:
  match: /api/
  type: service
  handler: { type: echo-user }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	a.Handler.ServeHTTP(rec, httptest.NewRequest("GET", "/api/", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestEnforcementAuthedProjects(t *testing.T) {
	reg := registry.New()
	registerEcho(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec:
  session: { key: "`+testKey+`" }
---
kind: Route
metadata: { name: spa, labels: { x: y } }
spec:
  match: /app/
  type: app
  handler: { type: echo-user }
  access: { auth: required }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/app/", nil)
	req.Header.Set("User-Agent", "UA")
	req.Header.Set("X-User-Id", "SPOOF") // must be stripped
	for _, c := range mintSessionCookie(t, testKey) {
		req.AddCookie(c)
	}
	a.Handler.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("authed status = %d, want 200", rec.Code)
	}
	if rec.Body.String() != "u-1|admins" {
		t.Fatalf("projected body = %q, want \"u-1|admins\"", rec.Body.String())
	}
}

func TestBuildValidatesRouteTypeWithoutSession(t *testing.T) {
	reg := registry.New()
	registerEcho(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec: {}
---
kind: Route
metadata: { name: bad }
spec:
  match: /x/
  type: totally-bogus
  handler: { type: echo-user }
`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Build(cfg, reg, nil); err == nil {
		t.Fatal("Build must fail on invalid route type even without a session manager")
	}
}

// fakeIssuer stands up a throwaway OIDC discovery+JWKS server so the IdP
// factory's eager discovery succeeds.
func fakeIssuer(t *testing.T) string {
	t.Helper()
	iss, _ := fakeIssuerMux(t)
	return iss
}

// fakeIssuerMux is fakeIssuer that also hands back the server's mux, so a test
// can add endpoints (the discovery document names /t as the token endpoint).
func fakeIssuerMux(t *testing.T) (string, *http.ServeMux) {
	t.Helper()
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"issuer":"` + srv.URL + `","authorization_endpoint":"` + srv.URL + `/a","token_endpoint":"` + srv.URL + `/t","jwks_uri":"` + srv.URL + `/jwks"}`))
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"keys":[]}`))
	})
	return srv.URL, mux
}

// refreshCountingIssuer is a fakeIssuer whose token endpoint answers the
// refresh_token grant with a fresh access token, and counts those requests.
func refreshCountingIssuer(t *testing.T) (issuer string, refreshes func() int) {
	t.Helper()
	iss, mux := fakeIssuerMux(t)
	var n atomic.Int64
	mux.HandleFunc("/t", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("grant_type") != "refresh_token" {
			http.Error(w, "unsupported grant", http.StatusBadRequest)
			return
		}
		n.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"at-refreshed","token_type":"Bearer","expires_in":3600,"refresh_token":"rt-rotated"}`))
	})
	return iss, func() int { return int(n.Load()) }
}

func TestEnforcementPublicAppRouteServedUnauth(t *testing.T) {
	reg := registry.New()
	registerEcho(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec:
  session: { key: "`+testKey+`" }
---
kind: Route
metadata: { name: spa }
spec:
  match: /pub/
  type: app
  handler: { type: echo-user }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	a.Handler.ServeHTTP(rec, httptest.NewRequest("GET", "/pub/", nil))
	if rec.Code != 200 {
		t.Fatalf("public app route status = %d, want 200", rec.Code)
	}
	// unauthenticated ⇒ no identity projected
	if rec.Body.String() != "|" {
		t.Fatalf("public unauth body = %q, want \"|\"", rec.Body.String())
	}
}

func TestEnforcementServiceAuthedProjects(t *testing.T) {
	reg := registry.New()
	registerEcho(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec:
  session: { key: "`+testKey+`" }
---
kind: Route
metadata: { name: api }
spec:
  match: /api/
  type: service
  handler: { type: echo-user }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/", nil)
	req.Header.Set("User-Agent", "UA")
	for _, c := range mintSessionCookie(t, testKey) {
		req.AddCookie(c)
	}
	a.Handler.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("authed service status = %d, want 200", rec.Code)
	}
	if rec.Body.String() != "u-1|admins" {
		t.Fatalf("service projected body = %q, want \"u-1|admins\"", rec.Body.String())
	}
}

// registerEchoBearer writes "X-User-Id|X-User-Groups|Authorization" so a test can
// assert both the projected identity and that the inbound Authorization survived.
func registerEchoBearer(reg *registry.Registry) {
	reg.Register(config.KindTerminalHandler, "echo-bearer", func(string, registry.RawConfig) (any, error) {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, r.Header.Get("X-User-Id")+"|"+r.Header.Get("X-User-Groups")+"|"+r.Header.Get("Authorization"))
		}), nil
	})
}

// newBearerIdP stands up a fake OIDC provider serving a real JWKS + userinfo, and
// returns its issuer URL and a signer for access tokens (aud defaults to clientID).
func newBearerIdP(t *testing.T, clientID string) (issuer string, signAccess func(claims map[string]any) string) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &priv.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}}
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": srv.URL, "authorization_endpoint": srv.URL + "/a", "token_endpoint": srv.URL + "/t",
			"jwks_uri": srv.URL + "/jwks", "userinfo_endpoint": srv.URL + "/userinfo",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) { _ = json.NewEncoder(w).Encode(jwks) })
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"sub": "user-123", "isMemberOf": []string{"cn=admins,ou=applicationRole"}})
	})
	signAccess = func(claims map[string]any) string {
		c := map[string]any{"iss": srv.URL, "aud": clientID, "sub": "user-123",
			"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}
		maps.Copy(c, claims)
		signer, err := jose.NewSigner(
			jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: priv, KeyID: "k1"}},
			(&jose.SignerOptions{}).WithType("JWT"))
		if err != nil {
			t.Fatal(err)
		}
		payload, _ := json.Marshal(c)
		jws, err := signer.Sign(payload)
		if err != nil {
			t.Fatal(err)
		}
		s, err := jws.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	return srv.URL, signAccess
}

func TestEnforcementBearerAuthedProjectsCookieless(t *testing.T) {
	reg := registry.New()
	registerEchoBearer(reg)
	idp.Register(reg)
	iss, signAccess := newBearerIdP(t, "c")
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec:
  identity:
    claims: [email]
    groups: { source: isMemberOf, match: [ou=applicationRole], render: cn }
---
kind: IdP
metadata: { name: corp }
spec: { type: oidc, issuer: `+iss+`, clientID: c, clientSecret: s, redirectURL: https://app/cb }
---
kind: Route
metadata: { name: api }
spec: { match: /api/, type: service, handler: { type: echo-bearer } }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	tok := signAccess(map[string]any{"email": "a@b.co", "isMemberOf": []any{"cn=admins,ou=applicationRole"}})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	a.Handler.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if rec.Body.String() != "user-123|admins|Bearer "+tok {
		t.Fatalf("body = %q (want id|groups|Authorization preserved)", rec.Body.String())
	}
}

func TestEnforcementBearerInvalid401(t *testing.T) {
	reg := registry.New()
	registerEchoBearer(reg)
	idp.Register(reg)
	iss, _ := newBearerIdP(t, "c")
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec:
  identity: { claims: [email] }
---
kind: IdP
metadata: { name: corp }
spec: { type: oidc, issuer: `+iss+`, clientID: c, clientSecret: s, redirectURL: https://app/cb }
---
kind: Route
metadata: { name: api }
spec: { match: /api/, type: service, handler: { type: echo-bearer } }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/", nil)
	req.Header.Set("Authorization", "Bearer not-a-jwt")
	a.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if rec.Header().Get("WWW-Authenticate") != `Bearer error="invalid_token"` {
		t.Fatalf("challenge = %q", rec.Header().Get("WWW-Authenticate"))
	}
}

func TestEnforcementAppRouteIgnoresBearer(t *testing.T) {
	reg := registry.New()
	registerEchoBearer(reg)
	idp.Register(reg)
	iss, signAccess := newBearerIdP(t, "c")
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec:
  identity: { claims: [email] }
  session: { key: "0123456789abcdef0123456789abcdef" }
---
kind: IdP
metadata: { name: corp }
spec: { type: oidc, issuer: `+iss+`, clientID: c, clientSecret: s, redirectURL: https://app/auth/callback }
---
kind: Route
metadata: { name: spa, labels: { x: y } }
spec: { match: /app/, type: app, handler: { type: echo-bearer }, access: { auth: required } }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/app/", nil)
	req.Header.Set("Authorization", "Bearer "+signAccess(map[string]any{}))
	a.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("app route must ignore Bearer and redirect, got %d", rec.Code)
	}
}

// appTestStore is an in-memory StateStore for the app e2e (registered under "memory").
type appTestStore struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (s *appTestStore) Get(_ context.Context, k string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[k]
	if !ok {
		return nil, session.ErrStateNotFound
	}
	return v, nil
}
func (s *appTestStore) Set(_ context.Context, k string, v []byte, _ time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[k] = v
	return nil
}
func (s *appTestStore) Delete(_ context.Context, k string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, k)
	return nil
}

func registerMemoryStore(reg *registry.Registry) {
	reg.Register(config.KindStateProvider, "memory", func(string, registry.RawConfig) (any, error) {
		return &appTestStore{m: map[string][]byte{}}, nil
	})
}

func TestBuildStatefulSessionReadThrough(t *testing.T) {
	reg := registry.New()
	registerEcho(reg)
	registerMemoryStore(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec:
  session: { key: "0123456789abcdef0123456789abcdef" }
  stateProvider: { type: memory }
---
kind: Route
metadata: { name: spa, labels: { x: y } }
spec: { match: /app/, type: app, handler: { type: echo-user }, access: { auth: required } }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if a.Session == nil {
		t.Fatal("stateful Session manager not built")
	}
	// mint a server-side session via the built manager, then read it back through the route
	wr := httptest.NewRecorder()
	mintReq := httptest.NewRequest("GET", "/", nil)
	mintReq.Header.Set("User-Agent", "UA")
	if err := a.Session.Issue(wr, mintReq, &idp.Identity{Subject: "u-1"},
		map[string]any{"email": "a@b.co"}, &idp.Tokens{AccessToken: "at", Expiry: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/app/", nil)
	req.Header.Set("User-Agent", "UA")
	for _, c := range wr.Result().Cookies() {
		req.AddCookie(c)
	}
	a.Handler.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("authed stateful read status = %d, want 200", rec.Code)
	}
	// echo-user writes "X-User-Id|X-User-Groups"; no identity.groups is configured
	// here, so the groups half is empty ⇒ "u-1|".
	if rec.Body.String() != "u-1|" {
		t.Fatalf("projected body = %q, want \"u-1|\"", rec.Body.String())
	}
}

func TestBuildStatefulUnknownTypeFails(t *testing.T) {
	reg := registry.New()
	registerEcho(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec:
  session: { key: "0123456789abcdef0123456789abcdef" }
  stateProvider: { type: nope }
---
kind: Route
metadata: { name: r }
spec: { match: /x/, type: app, handler: { type: echo-user } }
`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Build(cfg, reg, nil); err == nil {
		t.Fatal("Build must fail when stateProvider type is not registered")
	}
}

func TestBuildStateProviderRequiresSessionBlock(t *testing.T) {
	reg := registry.New()
	registerEcho(reg)
	registerMemoryStore(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec:
  stateProvider: { type: memory }
---
kind: Route
metadata: { name: r }
spec: { match: /x/, type: app, handler: { type: echo-user } }
`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Build(cfg, reg, nil); err == nil {
		t.Fatal("Build must fail when stateProvider is set without a session block")
	}
}

func TestBuildReverseProxyRouteServes(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(201)
		io.WriteString(w, "proxied")
	}))
	t.Cleanup(backend.Close)

	reg := registry.New()
	terminal.Register(reg) // includes reverse-proxy + api
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec: {}
---
kind: Route
metadata: { name: api }
spec:
  match: /svc/
  type: service
  handler: { type: reverse-proxy, upstream: `+backend.URL+`, stripPrefix: /svc }
  access: { auth: public }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	a.Handler.ServeHTTP(rec, httptest.NewRequest("GET", "/svc/thing", nil))
	if rec.Code != 201 || rec.Body.String() != "proxied" {
		t.Fatalf("proxy route status=%d body=%q", rec.Code, rec.Body.String())
	}
}

func TestBuildAPIRouteServes(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"v":1}`)
	}))
	t.Cleanup(backend.Close)

	reg := registry.New()
	terminal.Register(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec: {}
---
kind: Route
metadata: { name: dash }
spec:
  match: /dash/
  type: service
  handler:
    type: api
    backends:
      - { group: org, upstream: `+backend.URL+`, path: /org }
  access: { auth: public }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	a.Handler.ServeHTTP(rec, httptest.NewRequest("GET", "/dash/", nil))
	if rec.Code != 200 {
		t.Fatalf("api route status = %d", rec.Code)
	}
	if rec.Body.String() != `{"org":{"v":1}}`+"\n" { // json.Encoder appends a newline
		t.Fatalf("api route body = %q", rec.Body.String())
	}
}

func TestBuildServerSpanNamedByRoute(t *testing.T) {
	rec := tracetest.NewSpanRecorder()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec)))

	reg := registry.New()
	terminal.Register(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec: {}
---
kind: Route
metadata: { name: hc }
spec: { match: /health, handler: { type: health }, access: { auth: public } }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	a.Handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "http://h/health", nil))
	spans := rec.Ended()
	if len(spans) == 0 {
		t.Fatal("no server span")
	}
	// otelhttp v0.69.0 renames the server span itself once r.Pattern is populated
	// by ServeMux dispatch (internal/semconv.HTTPServer.SpanName: "{METHOD}
	// {route}"). The span name and http.route attribute come entirely from
	// otelhttp's own server instrumentation — HOG does not set either.
	named := false
	for _, s := range spans {
		if s.Name() == "GET /health" {
			named = true
		}
	}
	if !named {
		t.Fatalf("no server span named %q; got %v", "GET /health", spanNames(spans))
	}
}

func TestBuildRecoverMarksSpanError(t *testing.T) {
	rec := tracetest.NewSpanRecorder()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec)))
	reg := registry.New()
	terminal.Register(reg)
	reg.Register(config.KindTerminalHandler, "boom", func(string, registry.RawConfig) (any, error) {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { panic("boom") }), nil
	})
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec: {}
---
kind: Route
metadata: { name: b }
spec: { match: /boom, handler: { type: boom }, access: { auth: public } }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	rw := httptest.NewRecorder()
	a.Handler.ServeHTTP(rw, httptest.NewRequest("GET", "http://h/boom", nil))
	if rw.Code != 500 {
		t.Fatalf("status = %d, want 500", rw.Code)
	}
	spans := rec.Ended()
	errored := false
	for _, s := range spans {
		if s.Status().Code == codes.Error {
			errored = true
		}
	}
	if !errored {
		t.Fatal("panic did not mark a span error")
	}
}

// TestBuildAccessLogCarriesServiceAndConfiguredProperties verifies the
// service-decorated logger reaches the configured, trace-correlated access-log
// middleware wired into the skeleton: every access line carries the
// telemetry.Service.Name as `service`, plus the configured properties.
func TestBuildAccessLogCarriesServiceAndConfiguredProperties(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	reg := registry.New()
	terminal.Register(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec: {}
---
kind: Telemetry
metadata: { name: t }
spec:
  service: { name: edge }
  accessLog: { properties: [method, status] }
---
kind: Route
metadata: { name: hc }
spec: { match: /health, handler: { type: health }, access: { auth: public } }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, logger)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	rec := httptest.NewRecorder()
	a.Handler.ServeHTTP(rec, httptest.NewRequest("GET", "http://h/health", nil))
	if rec.Code != 200 {
		t.Fatalf("status = %d", rec.Code)
	}

	var line map[string]any
	found := false
	for l := range strings.SplitSeq(strings.TrimSpace(buf.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("log line not JSON: %v (%s)", err, l)
		}
		if m["msg"] == "access" {
			line = m
			found = true
		}
	}
	if !found {
		t.Fatalf("no access log line found in output: %s", buf.String())
	}
	if line["service"] != "edge" {
		t.Fatalf("service = %v, want edge", line["service"])
	}
	if line["method"] != "GET" {
		t.Fatalf("method = %v, want GET", line["method"])
	}
	if line["status"] != float64(200) {
		t.Fatalf("status = %v, want 200", line["status"])
	}
}

// TestBuildAccessLogAllowsStreamingFlush proves the wrapper chain built by the
// skeleton — otelhttp server handler → recover/request-id/access-log →
// terminal — stays flush-transparent, so httputil.ReverseProxy's
// FlushInterval:-1 SSE streaming (and websocket Hijack, which travels the same
// http.ResponseController/Unwrap path) reach the real ResponseWriter through
// the access-log wrapper. Without accessRecorder.Unwrap, ResponseController
// stops at the access-log layer and Flush fails with ErrNotSupported.
func TestBuildAccessLogAllowsStreamingFlush(t *testing.T) {
	reg := registry.New()
	terminal.Register(reg)
	reg.Register(config.KindTerminalHandler, "flushprobe", func(string, registry.RawConfig) (any, error) {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			err := http.NewResponseController(w).Flush()
			if err != nil {
				io.WriteString(w, "flush-err: "+err.Error())
				return
			}
			io.WriteString(w, "flush-ok")
		}), nil
	})
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec: {}
---
kind: Route
metadata: { name: s }
spec: { match: /s, handler: { type: flushprobe }, access: { auth: public } }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	rw := httptest.NewRecorder()
	a.Handler.ServeHTTP(rw, httptest.NewRequest("GET", "http://h/s", nil))
	if !strings.Contains(rw.Body.String(), "flush-ok") {
		t.Fatalf("streaming flush broken through the chain: %q", rw.Body.String())
	}
}

// TestBuildAccessLogRequestIDPresentForGeneratedIDs proves the request_id
// access-log property is populated even when the client sends no
// X-Request-Id: the request-id middleware (skeleton slot 2) generates one and
// sets it on the response header before access-log (slot 3) runs, and the
// access log reads it back via the recorder's response header.
func TestBuildAccessLogRequestIDPresentForGeneratedIDs(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	reg := registry.New()
	terminal.Register(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec: {}
---
kind: Telemetry
metadata: { name: t }
spec:
  service: { name: edge }
  accessLog: { properties: [request_id] }
---
kind: Route
metadata: { name: hc }
spec: { match: /health, handler: { type: health }, access: { auth: public } }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, logger)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	rec := httptest.NewRecorder()
	// No X-Request-Id set by the client: request-id middleware must generate one.
	a.Handler.ServeHTTP(rec, httptest.NewRequest("GET", "http://h/health", nil))
	if rec.Code != 200 {
		t.Fatalf("status = %d", rec.Code)
	}

	var line map[string]any
	found := false
	for l := range strings.SplitSeq(strings.TrimSpace(buf.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("log line not JSON: %v (%s)", err, l)
		}
		if m["msg"] == "access" {
			line = m
			found = true
		}
	}
	if !found {
		t.Fatalf("no access log line found in output: %s", buf.String())
	}
	rid, _ := line["request_id"].(string)
	if rid == "" {
		t.Fatalf("request_id empty for generated id: %+v", line)
	}
}

func spanNames(spans []sdktrace.ReadOnlySpan) []string {
	var out []string
	for _, s := range spans {
		out = append(out, s.Name())
	}
	return out
}

// TestObservabilityEndToEnd proves the full telemetry stack works together
// through the FULL built chain (otelhttp server handler → skeleton →
// reverse-proxy terminal → instrumented backend transport):
//  1. an inbound W3C traceparent is CONTINUED, so the server span and the
//     child backend client span share the inbound trace id;
//  2. the backend receives a W3C traceparent on that same trace;
//  3. the access log line carries `service` and `trace_id`;
//  4. a `http.server.request.duration` metric datapoint carries `http.route`
//     set to the matched route pattern.
func TestObservabilityEndToEnd(t *testing.T) {
	rec := tracetest.NewSpanRecorder()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec)))
	reader := sdkmetric.NewManualReader()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{}))

	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	var backendTP string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backendTP = r.Header.Get("traceparent")
		io.WriteString(w, "ok")
	}))
	t.Cleanup(backend.Close)

	reg := registry.New()
	terminal.Register(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec: {}
---
kind: Telemetry
metadata: { name: t }
spec: { service: { name: edge } }
---
kind: Route
metadata: { name: svc }
spec:
  match: /svc/
  type: service
  handler: { type: reverse-proxy, upstream: `+backend.URL+`, stripPrefix: /svc }
  access: { auth: public }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, logger)
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest("GET", "http://hog/svc/thing", nil)
	req.Header.Set("traceparent", "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")
	a.Handler.ServeHTTP(httptest.NewRecorder(), req)

	const traceID = "0af7651916cd43dd8448eb211c80319c"

	// (2) backend received a traceparent on the same trace
	if backendTP == "" || !strings.Contains(backendTP, traceID) {
		t.Fatalf("backend traceparent = %q (want trace %s)", backendTP, traceID)
	}
	// (1) server + client spans, both on the inbound trace
	spans := rec.Ended()
	if len(spans) < 2 {
		t.Fatalf("want server + client spans, got %d: %v", len(spans), spanNames(spans))
	}
	for _, s := range spans {
		if s.SpanContext().TraceID().String() != traceID {
			t.Fatalf("span %q on trace %s, want %s", s.Name(), s.SpanContext().TraceID(), traceID)
		}
	}
	// (3) access log carries service + trace_id
	if !bytes.Contains(buf.Bytes(), []byte(`"service":"edge"`)) ||
		!bytes.Contains(buf.Bytes(), []byte(`"trace_id":"`+traceID+`"`)) {
		t.Fatalf("access log missing service/trace_id: %s", buf.String())
	}
	// (4) server metric carries http.route
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	if !metricHasRoute(rm, "/svc/") {
		t.Fatalf("no http.server.* metric with http.route=/svc/: %+v", rm)
	}
}

// metricHasRoute reports whether any metric datapoint carries http.route=route.
func metricHasRoute(rm metricdata.ResourceMetrics, route string) bool {
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if hist, ok := m.Data.(metricdata.Histogram[float64]); ok {
				for _, dp := range hist.DataPoints {
					if v, present := dp.Attributes.Value("http.route"); present && v.AsString() == route {
						return true
					}
				}
			}
			if hist, ok := m.Data.(metricdata.Histogram[int64]); ok {
				for _, dp := range hist.DataPoints {
					if v, present := dp.Attributes.Value("http.route"); present && v.AsString() == route {
						return true
					}
				}
			}
		}
	}
	return false
}

func TestBuildAuthzAllowsSatisfyingPrincipal(t *testing.T) {
	reg := registry.New()
	registerEcho(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec:
  session: { key: "`+testKey+`" }
---
kind: Policy
metadata: { name: admins }
spec: { require: { groups: [admins] } }
---
kind: Route
metadata: { name: a }
spec: { match: /admin/, type: service, handler: { type: echo-user }, access: { authorize: [admins] } }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/admin/", nil)
	req.Header.Set("User-Agent", "UA")
	for _, c := range mintSessionCookie(t, testKey) {
		req.AddCookie(c)
	}
	a.Handler.ServeHTTP(rec, req)
	if rec.Code != 200 { // minted principal IS in group admins ⇒ policy satisfied
		t.Fatalf("admin principal ⇒ 200, got %d", rec.Code)
	}
}

func TestBuildAuthzDeniesNonSatisfyingPrincipal(t *testing.T) {
	reg := registry.New()
	registerEcho(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec:
  session: { key: "`+testKey+`" }
---
kind: Policy
metadata: { name: nobody }
spec: { require: { groups: [nobody] } }
---
kind: Route
metadata: { name: a }
spec: { match: /admin/, type: service, handler: { type: echo-user }, access: { authorize: [nobody] } }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/admin/", nil)
	req.Header.Set("User-Agent", "UA")
	for _, c := range mintSessionCookie(t, testKey) {
		req.AddCookie(c)
	}
	a.Handler.ServeHTTP(rec, req)
	if rec.Code != 403 { // minted principal NOT in group nobody ⇒ denied
		t.Fatalf("non-satisfying principal ⇒ 403, got %d", rec.Code)
	}
}

func TestBuildAuthzDanglingReferenceFailsBuild(t *testing.T) {
	reg := registry.New()
	registerEcho(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec: {}
---
kind: Route
metadata: { name: a }
spec: { match: /x/, type: app, handler: { type: echo-user }, access: { authorize: [nope] } }
`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Build(cfg, reg, nil); err == nil {
		t.Fatal("dangling policy reference must fail Build")
	}
}

func TestBuildAuthzBadRegoFailsBuild(t *testing.T) {
	reg := registry.New()
	registerEcho(reg)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "p.rego"), []byte("package hog.authz\nthis is not rego"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec: {}
---
kind: Policy
metadata: { name: bad }
spec: { rego: { path: `+dir+` } }
---
kind: Route
metadata: { name: a }
spec: { match: /x/, type: app, handler: { type: echo-user }, access: { authorize: [bad] } }
`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Build(cfg, reg, nil); err == nil {
		t.Fatal("bad rego must fail Build")
	}
}

func TestBuildNoPoliciesDefaultAllow(t *testing.T) {
	reg := registry.New()
	registerEcho(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec: {}
---
kind: Route
metadata: { name: a }
spec: { match: /open/, type: app, handler: { type: echo-user } }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	a.Handler.ServeHTTP(rec, httptest.NewRequest("GET", "/open/", nil))
	if rec.Code != 200 { // no policies referenced ⇒ default-allow
		t.Fatalf("no-policy route ⇒ 200, got %d", rec.Code)
	}
}

// TestBuildAuthzPolicyViaRouteGroupEnforced proves a policy applied through a
// matching RouteGroup's `policies` — not the route's own `policies` — is part
// of the route's effective policy set and is enforced.
func TestBuildAuthzPolicyViaRouteGroupEnforced(t *testing.T) {
	reg := registry.New()
	registerEcho(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec:
  session: { key: "`+testKey+`" }
---
kind: Policy
metadata: { name: restricted }
spec: { require: { groups: [nobody] } }
---
kind: RouteGroup
metadata: { name: locked }
spec:
  selector: { matchLabels: { tier: locked } }
  access: { authorize: [restricted] }
---
kind: Route
metadata: { name: a, labels: { tier: locked } }
spec: { match: /locked/, type: service, handler: { type: echo-user } }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/locked/", nil)
	req.Header.Set("User-Agent", "UA")
	for _, c := range mintSessionCookie(t, testKey) {
		req.AddCookie(c)
	}
	a.Handler.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("group-applied policy (require nobody) ⇒ 403, got %d", rec.Code)
	}
}

// TestBuildAuthzGatePerRouteIsolation proves the per-route authz gate built
// for a denying route does not leak onto an adjacent route built in the same
// pass: /locked/ (labeled, gets the RouteGroup's denying policy) must 403,
// while /open/ (unlabeled, no effective policy) must still 200.
func TestBuildAuthzGatePerRouteIsolation(t *testing.T) {
	reg := registry.New()
	registerEcho(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec:
  session: { key: "`+testKey+`" }
---
kind: Policy
metadata: { name: restricted }
spec: { require: { groups: [nobody] } }
---
kind: RouteGroup
metadata: { name: locked }
spec:
  selector: { matchLabels: { tier: locked } }
  access: { authorize: [restricted] }
---
kind: Route
metadata: { name: a, labels: { tier: locked } }
spec: { match: /locked/, type: service, handler: { type: echo-user } }
---
kind: Route
metadata: { name: b }
spec: { match: /open/, type: app, handler: { type: echo-user } }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	do := func(path string) int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("User-Agent", "UA")
		for _, c := range mintSessionCookie(t, testKey) {
			req.AddCookie(c)
		}
		a.Handler.ServeHTTP(rec, req)
		return rec.Code
	}
	if c := do("/locked/"); c != 403 {
		t.Fatalf("/locked/ (denying policy) ⇒ 403, got %d", c)
	}
	if c := do("/open/"); c != 200 {
		t.Fatalf("/open/ (no policy) ⇒ 200 (authz gate must not leak), got %d", c)
	}
}

func TestBuildForwardedStripsUntrustedProto(t *testing.T) {
	reg := registry.New()
	reg.Register(config.KindTerminalHandler, "echo-proto", func(string, registry.RawConfig) (any, error) {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, r.Header.Get("X-Forwarded-Proto"))
		}), nil
	})
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec: {}
---
kind: Route
metadata: { name: p }
spec: { match: /p, type: app, handler: { type: echo-proto }, access: { auth: public } }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/p", nil)
	req.RemoteAddr = "203.0.113.9:5555"
	req.Header.Set("X-Forwarded-Proto", "http")
	a.Handler.ServeHTTP(rec, req)
	if rec.Body.String() != "" {
		t.Fatalf("untrusted X-Forwarded-Proto reached the handler: %q", rec.Body.String())
	}
}

// TestBuildForwardedStripsUntrustedRealIP confirms the outermost forwarded
// wrap (applied before otelhttp, ahead of routing) strips a spoofed
// X-Real-IP from an untrusted peer end-to-end through a.Handler.
func TestBuildForwardedStripsUntrustedRealIP(t *testing.T) {
	reg := registry.New()
	reg.Register(config.KindTerminalHandler, "echo-real-ip", func(string, registry.RawConfig) (any, error) {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, r.Header.Get("X-Real-IP"))
		}), nil
	})
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec: {}
---
kind: Route
metadata: { name: p }
spec: { match: /p, type: app, handler: { type: echo-real-ip }, access: { auth: public } }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/p", nil)
	req.RemoteAddr = "203.0.113.9:5555"
	req.Header.Set("X-Real-IP", "9.9.9.9")
	a.Handler.ServeHTTP(rec, req)
	if rec.Body.String() != "" {
		t.Fatalf("untrusted X-Real-IP reached the handler: %q", rec.Body.String())
	}
}

func TestBuildForwardedTrustsWildcard(t *testing.T) {
	reg := registry.New()
	reg.Register(config.KindTerminalHandler, "echo-proto2", func(string, registry.RawConfig) (any, error) {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, r.Header.Get("X-Forwarded-Proto"))
		}), nil
	})
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec: { trustedProxies: ["*"] }
---
kind: Route
metadata: { name: p }
spec: { match: /p, type: app, handler: { type: echo-proto2 }, access: { auth: public } }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/p", nil)
	req.Header.Set("X-Forwarded-Proto", "http")
	a.Handler.ServeHTTP(rec, req)
	if rec.Body.String() != "http" {
		t.Fatalf("trusted X-Forwarded-Proto should be preserved, got %q", rec.Body.String())
	}
}

// TestBuildFailsFastOnBadTrustedProxies proves an invalid trustedProxies
// entry (not an IP, CIDR, or "*") fails Build rather than silently degrading
// the forwarded stage at request time.
func TestBuildFailsFastOnBadTrustedProxies(t *testing.T) {
	reg := registry.New()
	registerEcho(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec: { trustedProxies: ["bogus"] }
---
kind: Route
metadata: { name: p }
spec: { match: /p, type: app, handler: { type: echo-user }, access: { auth: public } }
`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Build(cfg, reg, nil); err == nil {
		t.Fatal("Build must fail fast on an invalid trustedProxies entry")
	}
}

// TestBuildSecurityDefaults proves the security stage is wired end-to-end
// through Build: the configurable security headers are set on every response,
// and a cross-origin unsafe request is rejected by CSRF protection.
func TestBuildSecurityDefaults(t *testing.T) {
	reg := registry.New()
	registerEcho(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec: {}
---
kind: Route
metadata: { name: p }
spec: { match: /p, type: app, handler: { type: echo-user }, access: { auth: public } }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	a.Handler.ServeHTTP(rec, httptest.NewRequest("GET", "/p", nil))
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing nosniff header: %v", rec.Header())
	}
	rec2 := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/p", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	a.Handler.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("cross-site POST = %d, want 403", rec2.Code)
	}
}

// TestBuildSecurityHeadersGatewayWide proves security is wired as the
// gateway-wide outermost wrap (forwarded(security(otel(mux)))), not a
// per-route skeleton slot: a request to a path with NO matching route still
// carries the security headers, since it never reaches a route's skeleton.
// This is what makes the raw auth endpoints (login/logout/callback/info,
// mounted directly on the mux) covered too.
func TestBuildSecurityHeadersGatewayWide(t *testing.T) {
	reg := registry.New()
	registerEcho(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec: {}
---
kind: Route
metadata: { name: p }
spec: { match: /p, type: app, handler: { type: echo-user }, access: { auth: public } }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	a.Handler.ServeHTTP(rec, httptest.NewRequest("GET", "/does-not-exist", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("missing nosniff header on unmatched path: %v", rec.Header())
	}
}

func TestBuildAuthzEndToEnd(t *testing.T) {
	reg := registry.New()
	registerEcho(reg)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "p.rego"), []byte(`package hog.authz
import rego.v1
deny contains msg if { input.request.method == "DELETE"; msg := "no deletes" }
`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec: {}
---
kind: Policy
metadata: { name: no-delete }
spec: { rego: { path: `+dir+` } }
---
kind: Route
metadata: { name: pub }
spec: { match: /pub/, type: app, handler: { type: echo-user }, access: { authorize: [no-delete] } }
---
kind: Route
metadata: { name: open }
spec: { match: /open/, type: app, handler: { type: echo-user } }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path string) int {
		rec := httptest.NewRecorder()
		a.Handler.ServeHTTP(rec, httptest.NewRequest(method, "http://h"+path, nil))
		return rec.Code
	}
	if c := do("GET", "/pub/"); c != 200 {
		t.Fatalf("GET /pub/ ⇒ %d, want 200 (rego allows GET)", c)
	}
	if c := do("DELETE", "/pub/"); c != 403 {
		t.Fatalf("DELETE /pub/ ⇒ %d, want 403 (rego deny)", c)
	}
	if c := do("DELETE", "/open/"); c != 200 {
		t.Fatalf("DELETE /open/ (no policies) ⇒ %d, want 200 (default-allow)", c)
	}
}

// TestBuildIssuesAssertionOnlyWhenHandlerOptsIn proves the identity-assertion
// issuing side end to end: a route whose handler sets forwardIdentity: true, on
// a gateway configured with identity.assertion.issue, forwards a verifiable
// X-Hog-Identity to the backend; a route without the flag does not.
func TestBuildIssuesAssertionOnlyWhenHandlerOptsIn(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seedB64 := base64.StdEncoding.EncodeToString(priv.Seed())

	var mu sync.Mutex
	headers := map[string]string{} // backend-observed path -> X-Hog-Identity
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		headers[r.URL.Path] = r.Header.Get(auth.DefaultAssertionHeader)
		mu.Unlock()
		io.WriteString(w, "ok")
	}))
	t.Cleanup(backend.Close)

	reg := registry.New()
	terminal.Register(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec:
  session: { key: "`+testKey+`" }
  identity:
    assertion:
      issue: { name: go-app, keyId: k1, key: "`+seedB64+`" }
---
kind: Route
metadata: { name: yes }
spec:
  match: /svc-yes/
  type: service
  handler: { type: reverse-proxy, upstream: `+backend.URL+`, forwardIdentity: true }
---
kind: Route
metadata: { name: no }
spec:
  match: /svc-no/
  type: service
  handler: { type: reverse-proxy, upstream: `+backend.URL+` }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatal(err)
	}

	do := func(path string) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("User-Agent", "UA")
		for _, c := range mintSessionCookie(t, testKey) {
			req.AddCookie(c)
		}
		a.Handler.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("%s ⇒ %d, want 200 (body %q)", path, rec.Code, rec.Body.String())
		}
	}
	do("/svc-yes/x")
	do("/svc-no/x")

	mu.Lock()
	gotYes, gotNo := headers["/svc-yes/x"], headers["/svc-no/x"]
	mu.Unlock()

	if gotYes == "" {
		t.Fatal("route with forwardIdentity: true must forward a minted assertion")
	}
	v := auth.NewAssertionVerifier("go-app", map[string]ed25519.PublicKey{"k1": pub})
	claims, err := v.Verify(gotYes)
	if err != nil {
		t.Fatalf("forwarded assertion does not verify: %v", err)
	}
	if claims.Subject != "u-1" {
		t.Fatalf("asserted subject = %q, want u-1", claims.Subject)
	}
	if gotNo != "" {
		t.Fatalf("route without forwardIdentity must not forward an assertion, got %q", gotNo)
	}
}

// TestBuildFailsOnUnparsableForwardIdentity proves a mistyped forwardIdentity
// value fails the build like every other handler-config decode, rather than
// silently becoming false. echo-user's own factory ignores its config node
// entirely, so only handlerForwardsIdentity's own decode can catch this.
// TestBuildRejectsForwardIdentityWithoutIssuer covers the one configuration in
// which a client could put an identity assertion in front of a backend: with no
// identity.assertion.issue there is no middleware to mint the header and none to
// strip it, so whatever the client sent would be forwarded verbatim.
func TestBuildRejectsForwardIdentityWithoutIssuer(t *testing.T) {
	reg := registry.New()
	registerEcho(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec: {}
---
kind: Route
metadata: { name: api }
spec:
  match: /api/
  type: service
  handler: { type: echo-user, forwardIdentity: true }
`))
	if err != nil {
		t.Fatal(err)
	}
	_, err = Build(cfg, reg, nil)
	if err == nil {
		t.Fatal("want an error: forwardIdentity without identity.assertion.issue would forward a client-supplied header")
	}
	if !strings.Contains(err.Error(), "forwardIdentity") || !strings.Contains(err.Error(), "assertion.issue") {
		t.Fatalf("error should name both the flag and the missing block, got: %v", err)
	}
}

func TestBuildFailsOnUnparsableForwardIdentity(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seedB64 := base64.StdEncoding.EncodeToString(priv.Seed())

	reg := registry.New()
	registerEcho(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec:
  identity:
    assertion:
      issue: { name: go-app, keyId: k1, key: "`+seedB64+`" }
---
kind: Route
metadata: { name: bad }
spec:
  match: /bad/
  type: service
  handler: { type: echo-user, forwardIdentity: "not-a-bool" }
`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Build(cfg, reg, nil); err == nil {
		t.Fatal("want an error for a forwardIdentity value that is not a bool")
	}
}

// TestBuildIssuesAssertionForAPIRouteWithForwardingBackend proves the
// aggregation (api) handler is covered too: a per-backend forwardIdentity is
// only checked on the reverse-proxy path unless the top-level flag OR any
// backend's own flag also arms IssueAssertion for the route as a whole.
func TestBuildIssuesAssertionForAPIRouteWithForwardingBackend(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seedB64 := base64.StdEncoding.EncodeToString(priv.Seed())

	var mu sync.Mutex
	headers := map[string]string{} // backend-observed path -> X-Hog-Identity
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		headers[r.URL.Path] = r.Header.Get(auth.DefaultAssertionHeader)
		mu.Unlock()
		io.WriteString(w, `{"v":1}`)
	}))
	t.Cleanup(backend.Close)

	reg := registry.New()
	terminal.Register(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec:
  session: { key: "`+testKey+`" }
  identity:
    assertion:
      issue: { name: go-app, keyId: k1, key: "`+seedB64+`" }
---
kind: Route
metadata: { name: dash }
spec:
  match: /dash/
  type: service
  handler:
    type: api
    backends:
      - { group: fwd, upstream: `+backend.URL+`, path: /fwd, forwardIdentity: true }
      - { group: nofwd, upstream: `+backend.URL+`, path: /nofwd }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/dash/", nil)
	req.Header.Set("User-Agent", "UA")
	for _, c := range mintSessionCookie(t, testKey) {
		req.AddCookie(c)
	}
	a.Handler.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status = %d, body %q", rec.Code, rec.Body.String())
	}

	mu.Lock()
	gotFwd, gotNoFwd := headers["/fwd"], headers["/nofwd"]
	mu.Unlock()

	if gotFwd == "" {
		t.Fatal("a backend with forwardIdentity: true must receive a minted assertion")
	}
	v := auth.NewAssertionVerifier("go-app", map[string]ed25519.PublicKey{"k1": pub})
	if _, err := v.Verify(gotFwd); err != nil {
		t.Fatalf("forwarded assertion does not verify: %v", err)
	}
	if gotNoFwd != "" {
		t.Fatalf("a backend without forwardIdentity must not receive an assertion, got %q", gotNoFwd)
	}
}

// TestBuildForwardsAssertionUnderConfiguredHeaderName proves the whole,
// assembled app (not just prepareBackendRequest in isolation) honors a
// non-default identity.assertion.issue.header end to end: forwarded under
// that name when the route opts in, and absent — under both the configured
// name and the default — when it does not.
func TestBuildForwardsAssertionUnderConfiguredHeaderName(t *testing.T) {
	const customHeader = "X-Custom-Identity"
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seedB64 := base64.StdEncoding.EncodeToString(priv.Seed())

	type observed struct{ custom, def string }
	var mu sync.Mutex
	headers := map[string]observed{}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		headers[r.URL.Path] = observed{custom: r.Header.Get(customHeader), def: r.Header.Get(auth.DefaultAssertionHeader)}
		mu.Unlock()
		io.WriteString(w, "ok")
	}))
	t.Cleanup(backend.Close)

	reg := registry.New()
	terminal.Register(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec:
  session: { key: "`+testKey+`" }
  identity:
    assertion:
      issue: { name: go-app, keyId: k1, key: "`+seedB64+`", header: `+customHeader+` }
---
kind: Route
metadata: { name: yes }
spec:
  match: /svc-yes/
  type: service
  handler: { type: reverse-proxy, upstream: `+backend.URL+`, forwardIdentity: true }
---
kind: Route
metadata: { name: no }
spec:
  match: /svc-no/
  type: service
  handler: { type: reverse-proxy, upstream: `+backend.URL+` }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatal(err)
	}

	do := func(path string) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("User-Agent", "UA")
		for _, c := range mintSessionCookie(t, testKey) {
			req.AddCookie(c)
		}
		a.Handler.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("%s ⇒ %d, want 200 (body %q)", path, rec.Code, rec.Body.String())
		}
	}
	do("/svc-yes/x")
	do("/svc-no/x")

	mu.Lock()
	gotYes, gotNo := headers["/svc-yes/x"], headers["/svc-no/x"]
	mu.Unlock()

	if gotYes.custom == "" {
		t.Fatal("route with forwardIdentity: true must forward the assertion under the configured header name")
	}
	v := auth.NewAssertionVerifier("go-app", map[string]ed25519.PublicKey{"k1": pub})
	if _, err := v.Verify(gotYes.custom); err != nil {
		t.Fatalf("forwarded assertion does not verify: %v", err)
	}
	if gotYes.def != "" {
		t.Fatalf("assertion must not also appear under the default header name, got %q", gotYes.def)
	}
	if gotNo.custom != "" || gotNo.def != "" {
		t.Fatalf("route without forwardIdentity must not forward an assertion under either name, got %+v", gotNo)
	}
}

// A verification-only IdP is the second instance of a two-instance deployment:
// it verifies Bearer access tokens the first instance obtained, holds no client
// secret, serves no callback, and mounts no auth endpoints.
func TestBuildVerificationOnlyIdPWithoutSession(t *testing.T) {
	reg := registry.New()
	terminal.Register(reg)
	idp.Register(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec: {}
---
kind: IdP
metadata: { name: corp }
spec: { type: oidc, issuer: `+fakeIssuer(t)+`, clientID: c, verificationOnly: true }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatalf("Build with a verificationOnly IdP: %v", err)
	}
	if a.IdP == nil {
		t.Fatal("App.IdP not set")
	}
	if !idp.IsVerificationOnly(a.IdP) {
		t.Fatal("the built IdP does not report itself verification-only")
	}
	rec := httptest.NewRecorder()
	a.Handler.ServeHTTP(rec, httptest.NewRequest("GET", "/auth/login", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("/auth/login on a verification-only gateway = %d, want 404", rec.Code)
	}
}

// A session says this gateway logs users in; a verification-only IdP says it
// cannot. Nothing else issues a session cookie, so the pair is a login flow
// that can never run: refuse it at build time.
func TestBuildRejectsVerificationOnlyIdPWithSession(t *testing.T) {
	reg := registry.New()
	terminal.Register(reg)
	idp.Register(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec:
  session:
    key: "0123456789abcdef0123456789abcdef"
  auth:
    loginPath: /auth/login
---
kind: IdP
metadata: { name: corp }
spec: { type: oidc, issuer: `+fakeIssuer(t)+`, clientID: c, verificationOnly: true }
`))
	if err != nil {
		t.Fatal(err)
	}
	_, err = Build(cfg, reg, nil)
	if err == nil {
		t.Fatal("want an error for a verificationOnly IdP on a gateway that also configures a session")
	}
	if !strings.Contains(err.Error(), "verificationOnly") || !strings.Contains(err.Error(), "session") {
		t.Fatalf("error = %v; want it to name verificationOnly and the session", err)
	}
}

// The connector itself refuses the credentials a verification-only instance
// would never spend, and the refusal surfaces through the build.
func TestBuildRejectsVerificationOnlyIdPWithClientSecret(t *testing.T) {
	reg := registry.New()
	terminal.Register(reg)
	idp.Register(reg)
	cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec: {}
---
kind: IdP
metadata: { name: corp }
spec: { type: oidc, issuer: `+fakeIssuer(t)+`, clientID: c, clientSecret: s, verificationOnly: true }
`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Build(cfg, reg, nil); err == nil {
		t.Fatal("want an error for verificationOnly combined with a clientSecret")
	}
}

// echoIdPAppRoute is an app route that requires a session and echoes
// "X-User-Id|X-User-Idp" (see registerEchoIdP).
const echoIdPAppRoute = `---
kind: Route
metadata: { name: spa }
spec: { match: /app/, type: app, handler: { type: echo-idp }, access: { auth: required } }
`

// buildFrom parses and builds a config, failing the test on any error.
func buildFrom(t *testing.T, reg *registry.Registry, yaml string) *App {
	t.Helper()
	cfg, err := Parse(mustDecode(t, yaml))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(cfg, reg, nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	return a
}

// issueSessionFor issues a session through the built app's own manager, as the
// callback of the IdP named provider would, and returns the cookies it set.
func issueSessionFor(t *testing.T, a *App, provider string, tok *idp.Tokens) []*http.Cookie {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("User-Agent", "UA")
	if err := a.Session.Issue(rec, req, &idp.Identity{Subject: "u-1", Provider: provider}, nil, tok); err != nil {
		t.Fatal(err)
	}
	return rec.Result().Cookies()
}

// getWithCookies sends GET target with the fingerprint header the session was
// issued under and the given cookies.
func getWithCookies(a *App, target string, cookies []*http.Cookie) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", target, nil)
	req.Header.Set("User-Agent", "UA")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	a.Handler.ServeHTTP(rec, req)
	return rec
}

func hourToken() *idp.Tokens {
	return &idp.Tokens{AccessToken: "at", Expiry: time.Now().Add(time.Hour)}
}

// Build tells the session manager which IdPs may own a session: a session keeps
// the IdP that issued it, and stops being one when that IdP is not configured.
func TestBuildSessionBoundToConfiguredIdPs(t *testing.T) {
	reg := registry.New()
	registerEchoIdP(reg)
	idp.Register(reg)
	issA, issB := fakeIssuer(t), fakeIssuer(t)
	two := buildFrom(t, reg, twoIdPGateway(issA, issB, "")+echoIdPAppRoute)

	fromB := issueSessionFor(t, two, "b", hourToken())
	if rec := getWithCookies(two, "/auth/session", fromB); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"idp":"b"`) {
		t.Fatalf("/auth/session → %d %s, want 200 reporting idp b", rec.Code, rec.Body.String())
	}
	if rec := getWithCookies(two, "/app/", fromB); rec.Code != http.StatusOK || rec.Body.String() != "u-1|b" {
		t.Fatalf("/app/ → %d %q, want 200 u-1|b", rec.Code, rec.Body.String())
	}

	// The same key, but IdP b is gone: its session is no longer one.
	onlyA := buildFrom(t, reg, `
kind: Gateway
metadata: { name: hog }
spec:
  session:
    key: "`+testKey+`"
---
kind: IdP
metadata: { name: a }
spec: { type: oidc, issuer: `+issA+`, clientID: c, clientSecret: s, redirectURL: https://app.example/auth/callback/a }
`+echoIdPAppRoute)
	if rec := getWithCookies(onlyA, "/auth/session", fromB); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a-only gateway, session from b: /auth/session → %d, want 401", rec.Code)
	}
	if rec := getWithCookies(onlyA, "/app/", fromB); rec.Code != http.StatusFound {
		t.Fatalf("a-only gateway, session from b: /app/ → %d, want a 302 to the login", rec.Code)
	}

	// With two IdPs a session that names none cannot be attributed to either.
	anonymous := issueSessionFor(t, two, "", hourToken())
	if rec := getWithCookies(two, "/auth/session", anonymous); rec.Code != http.StatusUnauthorized {
		t.Fatalf("two-IdP gateway, session with no IdP: /auth/session → %d, want 401", rec.Code)
	}
}

// A session sealed before sessions recorded their IdP survives the upgrade on a
// gateway with a single IdP, and is attributed to it.
func TestBuildLegacySessionOnSingleIdPGateway(t *testing.T) {
	// mintSessionCookie seals with a manager that knows no IdP and an Identity
	// with no Provider: what a build without multi-IdP wrote.
	legacy := mintSessionCookie(t, testKey)
	single := func(metadata string) *App {
		reg := registry.New()
		registerEchoIdP(reg)
		idp.Register(reg)
		return buildFrom(t, reg, `
kind: Gateway
metadata: { name: hog }
spec:
  session:
    key: "`+testKey+`"
---
kind: IdP
metadata: `+metadata+`
spec: { type: oidc, issuer: `+fakeIssuer(t)+`, clientID: c, clientSecret: s, redirectURL: https://app.example/auth/callback }
`+echoIdPAppRoute)
	}

	named := single("{ name: corp }")
	if rec := getWithCookies(named, "/auth/session", legacy); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"idp":"corp"`) {
		t.Fatalf("named IdP: /auth/session → %d %s, want 200 reporting idp corp", rec.Code, rec.Body.String())
	}
	if rec := getWithCookies(named, "/app/", legacy); rec.Code != http.StatusOK || rec.Body.String() != "u-1|corp" {
		t.Fatalf("named IdP: /app/ → %d %q, want 200 u-1|corp", rec.Code, rec.Body.String())
	}

	nameless := single("{}")
	if rec := getWithCookies(nameless, "/auth/session", legacy); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"subject":"u-1"`) {
		t.Fatalf("nameless IdP: /auth/session → %d %s, want 200 for u-1", rec.Code, rec.Body.String())
	}
	if rec := getWithCookies(nameless, "/app/", legacy); rec.Code != http.StatusOK || rec.Body.String() != "u-1|" {
		t.Fatalf("nameless IdP: /app/ → %d %q, want 200 u-1|", rec.Code, rec.Body.String())
	}
}

// Silent refresh sends a session's refresh token to the IdP that issued the
// session, and to no other.
func TestBuildSilentRefreshGoesToIssuingIdP(t *testing.T) {
	reg := registry.New()
	registerEchoIdP(reg)
	registerMemoryStore(reg)
	idp.Register(reg)
	issA, refreshedA := refreshCountingIssuer(t)
	issB, refreshedB := refreshCountingIssuer(t)
	a := buildFrom(t, reg, twoIdPGateway(issA, issB, "  stateProvider: { type: memory }")+echoIdPAppRoute)

	// The access token expires inside the default 60s refresh skew.
	cookies := issueSessionFor(t, a, "b", &idp.Tokens{AccessToken: "at", RefreshToken: "rt", Expiry: time.Now().Add(10 * time.Second)})
	if rec := getWithCookies(a, "/app/", cookies); rec.Code != http.StatusOK || rec.Body.String() != "u-1|b" {
		t.Fatalf("/app/ → %d %q, want 200 u-1|b", rec.Code, rec.Body.String())
	}
	if gotA, gotB := refreshedA(), refreshedB(); gotA != 0 || gotB != 1 {
		t.Fatalf("refresh requests: a=%d b=%d, want a=0 b=1", gotA, gotB)
	}
}

// Each IdP's callback redeems only the sign-ins started against that IdP.
func TestBuildCallbackBoundToItsIdP(t *testing.T) {
	reg := registry.New()
	terminal.Register(reg)
	idp.Register(reg)
	a := buildFrom(t, reg, twoIdPGateway(fakeIssuer(t), fakeIssuer(t), ""))

	login := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/auth/login?idp=b", nil)
	req.Header.Set("User-Agent", "UA")
	a.Handler.ServeHTTP(login, req)
	if login.Code != http.StatusFound {
		t.Fatalf("/auth/login?idp=b → %d, want 302", login.Code)
	}
	loc, err := url.Parse(login.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	state := loc.Query().Get("state")
	if state == "" {
		t.Fatalf("no state in the login redirect %s", loc)
	}
	target := "?code=c&state=" + url.QueryEscape(state)

	if rec := getWithCookies(a, "/auth/callback/a"+target, login.Result().Cookies()); rec.Code != http.StatusBadRequest {
		t.Fatalf("a's callback with a sign-in started at b → %d, want 400", rec.Code)
	}
	// b's callback accepts the state and goes on to the code exchange, which
	// the fake issuer (no token endpoint) fails: 502, not the 400 of a refusal.
	if rec := getWithCookies(a, "/auth/callback/b"+target, login.Result().Cookies()); rec.Code != http.StatusBadGateway {
		t.Fatalf("b's callback with its own sign-in → %d %q, want 502 (past the state check, exchange fails)", rec.Code, rec.Body.String())
	}
}

// A callback path that is also another mounted path is a build error, not a
// ServeMux pattern-conflict panic.
func TestBuildRejectsCallbackPathCollision(t *testing.T) {
	for _, tc := range []struct{ name, path, want string }{
		{"login", "/auth/login", `idp "corp": its callback path "/auth/login" collides with the login path`},
		{"logout", "/auth/logout", `idp "corp": its callback path "/auth/logout" collides with the logout path`},
		{"session info", "/auth/session", `idp "corp": its callback path "/auth/session" collides with the session info path`},
		{"route", "/app/", `idp "corp": its callback path "/app/" collides with route "spa"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg := registry.New()
			registerEchoIdP(reg)
			idp.Register(reg)
			cfg, err := Parse(mustDecode(t, `
kind: Gateway
metadata: { name: hog }
spec:
  session:
    key: "`+testKey+`"
---
kind: IdP
metadata: { name: corp }
spec: { type: oidc, issuer: `+fakeIssuer(t)+`, clientID: c, clientSecret: s, redirectURL: "https://app.example`+tc.path+`" }
`+echoIdPAppRoute))
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if p := recover(); p != nil {
					t.Fatalf("Build panicked: %v", p)
				}
			}()
			_, err = Build(cfg, reg, nil)
			if err == nil || err.Error() != tc.want {
				t.Fatalf("Build err = %v, want %s", err, tc.want)
			}
		})
	}
}

// A gateway with a session and no IdP resource vouches for no IdP: a session
// that names one (issued before every IdP was removed from the config) is
// refused, while a session that never recorded an IdP keeps working.
func TestBuildSessionNamingIdPRefusedWithoutIdPResource(t *testing.T) {
	reg := registry.New()
	registerEchoIdP(reg)
	idp.Register(reg)
	two := buildFrom(t, reg, twoIdPGateway(fakeIssuer(t), fakeIssuer(t), "")+echoIdPAppRoute)
	fromB := issueSessionFor(t, two, "b", hourToken())
	if rec := getWithCookies(two, "/app/", fromB); rec.Code != http.StatusOK || rec.Body.String() != "u-1|b" {
		t.Fatalf("two-IdP gateway: /app/ → %d %q, want 200 u-1|b", rec.Code, rec.Body.String())
	}

	// The same key and session block, but no IdP resource at all.
	none := buildFrom(t, reg, `
kind: Gateway
metadata: { name: hog }
spec:
  session:
    key: "`+testKey+`"
`+echoIdPAppRoute)
	if rec := getWithCookies(none, "/app/", fromB); rec.Code != http.StatusFound {
		t.Fatalf("no-IdP gateway, session from b: /app/ → %d %q, want a 302 to the login", rec.Code, rec.Body.String())
	}

	// A session that never recorded an IdP is still served, unattributed.
	legacy := mintSessionCookie(t, testKey)
	if rec := getWithCookies(none, "/app/", legacy); rec.Code != http.StatusOK || rec.Body.String() != "u-1|" {
		t.Fatalf("no-IdP gateway, session with no IdP: /app/ → %d %q, want 200 u-1|", rec.Code, rec.Body.String())
	}
}
