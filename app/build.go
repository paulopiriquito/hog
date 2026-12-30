// Package app assembles loaded resources into a running http.Handler: it parses
// resources into typed config and builds a per-route middleware chain.
package app

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/paulopiriquito/hog/v2/auth"
	"github.com/paulopiriquito/hog/v2/authz"
	"github.com/paulopiriquito/hog/v2/chain"
	"github.com/paulopiriquito/hog/v2/config"
	"github.com/paulopiriquito/hog/v2/gateway"
	"github.com/paulopiriquito/hog/v2/idp"
	"github.com/paulopiriquito/hog/v2/registry"
	"github.com/paulopiriquito/hog/v2/route"
	"github.com/paulopiriquito/hog/v2/security"
	"github.com/paulopiriquito/hog/v2/selector"
	"github.com/paulopiriquito/hog/v2/session"
	"github.com/paulopiriquito/hog/v2/telemetry"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"gopkg.in/yaml.v3"
)

// PluginInstance is a configured request- or response-plugin declared by a
// resource. Order is its document index, used to order plugins within a slot.
type PluginInstance struct {
	Name     string
	Type     string
	Selector selector.Selector
	Config   yaml.Node
	Order    int
}

// pluginSpec is the decoded spec of a RequestPlugin/ResponsePlugin resource.
type pluginSpec struct {
	Type     string            `yaml:"type"`
	Selector selector.Selector `yaml:"selector"`
	Config   yaml.Node         `yaml:"config"`
}

// App is the assembled runtime: the request handler plus shared services that
// auth middlewares and endpoints depend on. IdPs is the set of configured
// identity providers (nil if none); IdP is the default one — the IdP a login
// without an idp parameter runs against, or the first configured IdP when none
// can log anyone in.
type App struct {
	Handler http.Handler
	IdP     idp.IdP
	IdPs    *idp.Set
	Session session.Manager
}

// Config is the typed, parsed configuration of a HOG instance.
type Config struct {
	Gateway         gateway.Settings
	Routes          []route.Route
	Groups          []route.RouteGroup
	RequestPlugins  []PluginInstance
	ResponsePlugins []PluginInstance
	IdPResources    []config.Resource
	Telemetry       telemetry.Config
	Policies        []config.Resource
}

// Parse converts loaded resources into a typed Config. Document order (the
// slice order) is preserved and recorded on each plugin instance.
func Parse(resources []config.Resource) (Config, error) {
	var cfg Config
	var gatewaySeen bool
	var telemetrySeen bool
	for i, r := range resources {
		switch r.Kind {
		case config.KindGateway:
			if gatewaySeen {
				return Config{}, fmt.Errorf("config must contain exactly one Gateway resource (duplicate %q)", r.Metadata.Name)
			}
			g, err := gateway.FromResource(r)
			if err != nil {
				return Config{}, err
			}
			cfg.Gateway = g
			gatewaySeen = true
		case config.KindRoute:
			rt, err := route.ParseRoute(r)
			if err != nil {
				return Config{}, err
			}
			cfg.Routes = append(cfg.Routes, rt)
		case config.KindRouteGroup:
			g, err := route.ParseGroup(r)
			if err != nil {
				return Config{}, err
			}
			cfg.Groups = append(cfg.Groups, g)
		case config.KindRequestPlugin, config.KindResponsePlugin:
			pi, err := parsePlugin(r, i)
			if err != nil {
				return Config{}, err
			}
			if r.Kind == config.KindRequestPlugin {
				cfg.RequestPlugins = append(cfg.RequestPlugins, pi)
			} else {
				cfg.ResponsePlugins = append(cfg.ResponsePlugins, pi)
			}
		case config.KindIdP:
			cfg.IdPResources = append(cfg.IdPResources, r)
		case config.KindPolicy:
			cfg.Policies = append(cfg.Policies, r)
		case config.KindTelemetry:
			if telemetrySeen {
				return Config{}, fmt.Errorf("config must contain at most one Telemetry resource (duplicate %q)", r.Metadata.Name)
			}
			tc, err := telemetry.FromResource(r)
			if err != nil {
				return Config{}, err
			}
			cfg.Telemetry = tc
			telemetrySeen = true
		default:
			return Config{}, fmt.Errorf("unknown resource kind %q (%s)", r.Kind, r.Metadata.Name)
		}
	}
	if !gatewaySeen {
		return Config{}, fmt.Errorf("config must contain exactly one Gateway resource")
	}
	if !telemetrySeen {
		cfg.Telemetry = telemetry.Default()
	}
	return cfg, nil
}

func parsePlugin(r config.Resource, order int) (PluginInstance, error) {
	var s pluginSpec
	if err := r.Spec.Decode(&s); err != nil {
		return PluginInstance{}, fmt.Errorf("%s %q: %w", r.Kind, r.Metadata.Name, err)
	}
	if s.Type == "" {
		return PluginInstance{}, fmt.Errorf("%s %q: spec.type is required", r.Kind, r.Metadata.Name)
	}
	return PluginInstance{
		Name: r.Metadata.Name, Type: s.Type, Selector: s.Selector, Config: s.Config, Order: order,
	}, nil
}

// Build assembles cfg into an *App: one ServeMux where each route's pattern
// maps to its composed chain (fixed skeleton + matching request-plugins +
// matching response-plugins + terminal), plus the set of configured IdPs (if any).
// reg supplies module instances.
func Build(cfg Config, reg *registry.Registry, logger *slog.Logger) (*App, error) {
	if logger == nil {
		logger = slog.Default()
	}
	logger = logger.With("service", cfg.Telemetry.Service.Name)
	accessLog := telemetry.AccessLog(cfg.Telemetry.AccessLog, logger)
	authCfg, err := auth.FromYAML(cfg.Gateway.Auth)
	if err != nil {
		return nil, err
	}
	loginPath := authCfg.LoginPath
	idps, err := buildIdPs(cfg.IdPResources, reg, authCfg.DefaultIdP)
	if err != nil {
		return nil, err
	}
	var active idp.IdP
	if idps != nil {
		if _, p, ok := idps.Default(); ok {
			active = p
		} else {
			active, _ = idps.Get(idps.Names()[0])
		}
	}
	idCfg, err := session.ParseIdentity(cfg.Gateway.Identity)
	if err != nil {
		return nil, err
	}
	sess, sessCfg, err := buildSession(cfg.Gateway, idCfg, reg, idps)
	if err != nil {
		return nil, err
	}
	// A verification-only IdP cannot run the authorization-code flow, and the
	// callback of that flow is the only thing in HOG that ever issues a session
	// cookie. So a session block on a gateway where no IdP can log anyone in
	// describes a login that can never happen: no login, callback or logout
	// endpoint would be mounted, and every protected app route would redirect to
	// a path that 404s. Refuse it at build time instead of booting a gateway
	// whose login is a dead end. A verification-only IdP beside a login-capable
	// one is fine: it only verifies Bearer tokens.
	// (The `auth` block alone is not part of this: without a session it is inert
	// for any configuration, verification-only or not.)
	if sess != nil && idps != nil && len(idps.LoginNames()) == 0 {
		return nil, fmt.Errorf("no IdP can log users in (every IdP is declared verificationOnly) but the gateway also configures a session: a verification-only IdP cannot run the login flow that issues the session cookie, so no login, callback or logout endpoint can be mounted. Remove the session block to run this instance as a token-verifying gateway, or give an IdP a clientSecret and redirectURL and drop verificationOnly")
	}
	// Identity resolution gates. SessionGate is nil-safe (pass-through when no
	// cookie manager); the Bearer gate is available whenever an IdP is configured.
	sessionGate := auth.SessionGate(sess)
	var bearerGate chain.Middleware
	if idps != nil {
		bearerGate = auth.BearerGateSet(idps, idCfg, logger)
	}
	// Identity assertion hand-off between HOG instances: accept (enrich a
	// Bearer-authenticated principal, or — with requireBearer:false — authenticate
	// on the assertion alone) and issue (mint one for a proxied backend hop).
	var assertionGate, issueMW chain.Middleware
	if idCfg.Assertion != nil && idCfg.Assertion.Accept != nil {
		acc := idCfg.Assertion.Accept
		keys := make(map[string]ed25519.PublicKey, len(acc.Keys))
		for kid, k := range acc.Keys {
			keys[kid] = ed25519.PublicKey(k)
		}
		assertionGate = auth.AssertionGate(auth.NewAssertionVerifier(acc.Issuer, keys), acc.Header, acc.RequireBearer, logger)
	}
	if idCfg.Assertion != nil && idCfg.Assertion.Issue != nil {
		is := idCfg.Assertion.Issue
		issuer, err := auth.NewAssertionIssuer(is.Name, is.KeyID, is.Seed, is.TTL)
		if err != nil {
			return nil, err
		}
		issueMW = auth.IssueAssertion(issuer, is.Header, logger)
	}
	groupsAs := "groups"
	if idCfg.Groups != nil && idCfg.Groups.As != "" {
		groupsAs = idCfg.Groups.As
	}
	if sess != nil && idps == nil {
		logger.Warn("session configured without an IdP: protected routes will redirect to the login path, but the auth endpoints are not mounted",
			"loginPath", loginPath)
	}
	mux := http.NewServeMux()
	seen := make(map[string]string) // match pattern -> first route name using it
	compiledPolicies, err := authz.Compile(context.Background(), cfg.Policies)
	if err != nil {
		return nil, err
	}
	if err := checkPolicyIdPs(compiledPolicies, idps); err != nil {
		return nil, err
	}
	trusted, err := chain.ParseTrustedProxies(cfg.Gateway.TrustedProxies)
	if err != nil {
		return nil, err
	}
	forwarded := chain.Forwarded(trusted)
	secCfg, err := security.Parse(cfg.Gateway.Security)
	if err != nil {
		return nil, err
	}
	securityMW, err := security.Build(secCfg)
	if err != nil {
		return nil, err
	}
	for _, rt := range cfg.Routes {
		if prev, dup := seen[rt.Match]; dup {
			return nil, fmt.Errorf("route %q: duplicate match %q (already used by route %q)", rt.Name, rt.Match, prev)
		}
		seen[rt.Match] = rt.Name
		terminal, err := buildTerminal(rt, reg)
		if err != nil {
			return nil, err
		}
		reqMW, err := resolvePlugins(config.KindRequestPlugin, cfg.RequestPlugins, rt.Labels, reg)
		if err != nil {
			return nil, err
		}
		respMW, err := resolvePlugins(config.KindResponsePlugin, cfg.ResponsePlugins, rt.Labels, reg)
		if err != nil {
			return nil, err
		}
		// Resolve every route's effective policy so an invalid type/auth value
		// fails the build regardless of whether a session manager is configured.
		resolved, rerr := route.Resolve(rt, cfg.Groups)
		if rerr != nil {
			return nil, rerr
		}
		authActive := sess != nil || idps != nil || assertionGate != nil
		var gates chain.Gates
		if authActive {
			slot := sessionGate
			if resolved.Type == "service" {
				switch {
				case bearerGate != nil && assertionGate != nil:
					// cookie (outer) → bearer → assertion (inner): the assertion only
					// enriches the principal the Bearer gate already authenticated.
					slot = combine(sessionGate, combine(bearerGate, assertionGate))
				case bearerGate != nil:
					slot = combine(sessionGate, bearerGate) // cookie (outer) then bearer (inner)
				case assertionGate != nil:
					// No IdP configured: the peer's identity assertion is the sole credential.
					slot = combine(sessionGate, assertionGate)
				}
			}
			gates = chain.Gates{
				Session:    slot,
				AuthGate:   auth.AuthGate(resolved.Auth == "required", resolved.Type == "app", loginPath),
				Projection: auth.ProjectionGate(resolved.Projection, groupsAs),
			}
		} else if resolved.Auth == "required" {
			logger.Warn("route requires auth but neither a session nor an IdP is configured; it will be served WITHOUT enforcement",
				"route", rt.Name, "match", rt.Match)
		}
		// Authz is resolved independent of authActive: a policy may authorize
		// on request attributes alone, without a session/IdP configured.
		if len(resolved.Authorize) > 0 {
			pols := make([]*authz.Policy, 0, len(resolved.Authorize))
			for _, name := range resolved.Authorize {
				pol, ok := compiledPolicies[name]
				if !ok {
					return nil, fmt.Errorf("route %q: unknown policy %q", rt.Name, name)
				}
				pols = append(pols, pol)
			}
			denyRedirect := ""
			if resolved.OnDeny != nil && resolved.Type == "app" {
				denyRedirect = resolved.OnDeny.Redirect
			}
			gates.Authz = authz.Gate(pols, rt.Name, rt.Labels, denyRedirect, logger)
		}
		obs := chain.Observability{AccessLog: accessLog}
		mws := append([]chain.Middleware{}, chain.Skeleton(logger, gates, obs)...)
		mws = append(mws, reqMW...)
		mws = append(mws, respMW...)
		forwards, err := handlerForwardsIdentity(rt.Handler.Config)
		if err != nil {
			return nil, fmt.Errorf("route %q: forwardIdentity: %w", rt.Name, err)
		}
		if forwards {
			if issueMW == nil {
				// Without an issuer nothing mints the header and nothing strips it,
				// so the only value the backend could receive is one the client sent.
				// Refuse the configuration rather than forward a spoofed identity.
				return nil, fmt.Errorf("route %q: the handler sets forwardIdentity but the gateway configures no identity.assertion.issue, so the only assertion a backend could receive is one supplied by the client", rt.Name)
			}
			// Runs closest to the terminal handler: it mints from the principal
			// the gates above resolved, right before the request leaves for the backend.
			mws = append(mws, issueMW)
		}
		mux.Handle(rt.Match, chain.Compose(terminal, mws...))
	}
	if idps != nil && sess != nil {
		sealer, err := session.NewSealer(sessCfg.Key)
		if err != nil {
			return nil, err
		}
		h := auth.NewHandlersSet(idps, sess, sealer, authCfg, *sessCfg, idCfg)
		mux.HandleFunc(authCfg.LoginPath, h.Login)
		// Logout is state-changing, so it is POST-only (a non-POST gets 405 from the
		// mux). Same-origin is enforced by the gateway-wide security stage: a POST is
		// an unsafe method, so CrossOriginProtection rejects a cross-origin logout.
		// This closes cross-site forced-logout (the old any-method mount allowed a
		// cross-site GET navigation to clear the session).
		mux.HandleFunc("POST "+authCfg.LogoutPath, h.Logout)
		callbacks, err := callbackPaths(cfg.IdPResources, idps)
		if err != nil {
			return nil, err
		}
		for _, cb := range callbacks {
			if with := callbackCollision(cb.path, authCfg, sessCfg.InfoPath, seen); with != "" {
				return nil, fmt.Errorf("idp %q: its callback path %q collides with %s", cb.name, cb.path, with)
			}
			mux.HandleFunc(cb.path, h.CallbackFor(cb.name))
		}
		mux.Handle(sessCfg.InfoPath, session.InfoHandler(sess))
	}
	// Wrap the whole mux in the OTel server handler. We deliberately use the
	// default (child) association, NOT WithPublicEndpoint: HOG runs behind a
	// trusted TLS-terminating LB and is designed to CONTINUE an inbound
	// traceparent (Datadog-interoperable distributed tracing), not start a new
	// linked trace.
	var handler http.Handler = otelhttp.NewHandler(mux, "hog")
	// Gateway-wide edge layers wrap the whole mux (routes AND the raw /auth/*
	// endpoints), applied gateway-wide instead of as per-route skeleton slots
	// so they also cover the raw auth endpoints. security (CSRF + response
	// headers) wraps otel, so it runs BEFORE otel creates the span: a CSRF
	// 403 short-circuits before the span exists and is intentionally not
	// traced. security only reads Origin/Sec-Fetch-Site/Host and sets
	// response headers, so it composes cleanly under forwarded.
	handler = securityMW.Wrap(handler)
	// forwarded is the single OUTERMOST wrapper of the whole handler, so it
	// runs first, before security and otel: otel reads raw X-Forwarded-For
	// for the span's client.address, so untrusted
	// X-Forwarded-*/Forwarded/X-Real-IP headers must be stripped before otel
	// (or any route) ever sees them. forwarded never touches traceparent, so
	// trace continuation from a trusted LB is unaffected.
	handler = forwarded.Wrap(handler)
	return &App{Handler: handler, IdP: active, IdPs: idps, Session: sess}, nil
}

// idpCallback is one login-capable IdP and the path its callback is mounted at.
type idpCallback struct{ name, path string }

// callbackPaths derives the callback route of every login-capable IdP from its
// redirectURL. Two IdPs on one path is an error: the path is what tells HOG
// which provider a response came from.
func callbackPaths(resources []config.Resource, idps *idp.Set) ([]idpCallback, error) {
	login := idps.LoginNames()
	seen := make(map[string]string, len(login))
	out := make([]idpCallback, 0, len(login))
	for _, r := range resources {
		if !slices.Contains(login, r.Metadata.Name) {
			continue
		}
		p := callbackPath(r)
		if prev, dup := seen[p]; dup {
			return nil, fmt.Errorf("idp %q: its callback path %q (the path of redirectURL) is already used by idp %q; give each IdP its own redirectURL path, e.g. /auth/callback/%s",
				r.Metadata.Name, p, prev, r.Metadata.Name)
		}
		seen[p] = r.Metadata.Name
		out = append(out, idpCallback{name: r.Metadata.Name, path: p})
	}
	return out, nil
}

// callbackCollision names what else is mounted at a callback path, or returns
// "" when the path is free. routes maps each route's match pattern to its name.
// The mux would panic on the login path, the session info path and a route with
// the same pattern; the logout path is mounted for POST only, so the mux would
// accept it, but a callback that shares it is refused as well.
func callbackCollision(path string, authCfg auth.Config, infoPath string, routes map[string]string) string {
	switch path {
	case authCfg.LoginPath:
		return "the login path"
	case authCfg.LogoutPath:
		return "the logout path"
	case infoPath:
		return "the session info path"
	}
	if name, ok := routes[path]; ok {
		return fmt.Sprintf("route %q", name)
	}
	return ""
}

// callbackPath derives the OAuth callback path from an IdP resource's
// redirectURL (it must match what the IdP redirects to). Default /auth/callback.
func callbackPath(r config.Resource) string {
	var spec struct {
		RedirectURL string `yaml:"redirectURL"`
	}
	if err := r.Spec.Decode(&spec); err != nil || spec.RedirectURL == "" {
		return "/auth/callback"
	}
	u, err := url.Parse(spec.RedirectURL)
	if err != nil || u.Path == "" {
		return "/auth/callback"
	}
	return u.Path
}

// combine runs a (outer) then b (inner) as a single Middleware, so the request
// flows a → b → next on the way in.
func combine(a, b chain.Middleware) chain.Middleware {
	return chain.Func(func(next http.Handler) http.Handler { return a.Wrap(b.Wrap(next)) })
}

// buildSession constructs the session Manager: a server-side stateManager when a
// stateProvider block is configured (the IdP set is threaded in for silent refresh),
// else the stateless cookie manager. An absent session block ⇒ nil manager (or an
// error if a stateProvider is set without one). A bad session key, an unknown
// stateProvider type, or store-construction failure all fail-fast.
func buildSession(g gateway.Settings, idCfg session.IdentityConfig, reg *registry.Registry, idps *idp.Set) (session.Manager, *session.Config, error) {
	if g.Session.Kind == 0 {
		if g.StateProvider.Kind != 0 {
			return nil, nil, fmt.Errorf("stateProvider is configured but no session block is present (the session key encrypts the at-rest record)")
		}
		return nil, nil, nil
	}
	cfg, err := session.FromYAML(g.Session)
	if err != nil {
		return nil, nil, err
	}
	cfg.PassportClaims = idCfg.Claims
	cfg.Groups = idCfg.Groups
	cfg.SubjectClaim = idCfg.SubjectClaim
	// The assembled gateway always knows its IdP set, so the set is authoritative
	// even when empty: with no IdP resource, a session that names an IdP is
	// refused. LoginNames is nil-safe.
	cfg.EnforceIdP = true
	cfg.KnownIdPs = idps.LoginNames()

	if g.StateProvider.Kind != 0 {
		spc, err := session.ParseStateProvider(g.StateProvider)
		if err != nil {
			return nil, nil, err
		}
		raw, err := reg.Build(config.KindStateProvider, spc.Type, registry.RawConfig{Node: spc.Config})
		if err != nil {
			return nil, nil, fmt.Errorf("stateProvider %q: %w", spc.Type, err)
		}
		store, ok := raw.(session.StateStore)
		if !ok {
			return nil, nil, fmt.Errorf("stateProvider %q is not a session.StateStore", spc.Type)
		}
		m, err := session.NewStateManagerFor(cfg, store, refreshersFor(idps), spc.RefreshSkew, spc.KeyPrefix)
		if err != nil {
			return nil, nil, fmt.Errorf("stateProvider %q: %w", spc.Type, err)
		}
		return m, &cfg, nil
	}

	m, err := session.NewManager(cfg)
	if err != nil {
		return nil, nil, err
	}
	return m, &cfg, nil
}

// refreshersFor resolves, per session, the IdP that silent refresh goes to: the
// one that issued the session. A verification-only IdP never issued a refresh
// token, and an IdP no longer configured cannot be reached, so both yield nil.
func refreshersFor(idps *idp.Set) session.Refreshers {
	if idps == nil {
		return nil
	}
	return func(name string) session.Refresher {
		p, ok := idps.Get(name)
		if !ok || idp.IsVerificationOnly(p) {
			return nil
		}
		return p
	}
}

// buildIdPs instantiates every IdP resource (fail-fast) into a Set, in document
// order. No IdP resource yields a nil Set. defaultName is auth.defaultIdP.
func buildIdPs(resources []config.Resource, reg *registry.Registry, defaultName string) (*idp.Set, error) {
	if len(resources) == 0 {
		if defaultName != "" {
			return nil, fmt.Errorf("auth.defaultIdP %q is set but the config has no IdP resource", defaultName)
		}
		return nil, nil
	}
	entries := make([]idp.Named, 0, len(resources))
	for _, r := range resources {
		var spec struct {
			Type string `yaml:"type"`
		}
		if err := r.Spec.Decode(&spec); err != nil {
			return nil, fmt.Errorf("idp %q: %w", r.Metadata.Name, err)
		}
		if spec.Type == "" {
			return nil, fmt.Errorf("idp %q: spec.type is required", r.Metadata.Name)
		}
		m, err := reg.Build(config.KindIdP, spec.Type, registry.RawConfig{Node: r.Spec})
		if err != nil {
			return nil, err
		}
		got, ok := m.(idp.IdP)
		if !ok {
			return nil, fmt.Errorf("idp %q (type %q) is not an idp.IdP", r.Metadata.Name, spec.Type)
		}
		entries = append(entries, idp.Named{Name: r.Metadata.Name, IdP: got})
	}
	return idp.NewSet(entries, defaultName)
}

// checkPolicyIdPs rejects a policy whose require.idp names an IdP that is not
// configured: no principal could ever carry that name. Policies are checked in
// name order so the reported one is stable. A nil idps has no names.
func checkPolicyIdPs(policies map[string]*authz.Policy, idps *idp.Set) error {
	configured := idps.Names()
	list := "none"
	if len(configured) > 0 {
		list = strings.Join(configured, ", ")
	}
	for _, key := range slices.Sorted(maps.Keys(policies)) {
		p := policies[key]
		if p.Require == nil {
			continue
		}
		for _, name := range p.Require.IdP {
			if !slices.Contains(configured, name) {
				return fmt.Errorf("policy %q: require.idp names %q, which is not a configured IdP (configured: %s)", p.Name, name, list)
			}
		}
	}
	return nil
}

// handlerForwardsIdentity reads the terminal handler's forwardIdentity flag so an
// assertion is minted only for routes that hand identity to a peer HOG instance.
// True when either the top-level flag (reverse-proxy) is set, or any entry of
// the api-handler's backends list (terminal/aggregate.go backendConfig) sets its
// own — a per-backend forwardIdentity: true otherwise had no effect end to end,
// since only the reverse-proxy path was ever checked here.
func handlerForwardsIdentity(node yaml.Node) (bool, error) {
	var h struct {
		ForwardIdentity bool `yaml:"forwardIdentity"`
		Backends        []struct {
			ForwardIdentity bool `yaml:"forwardIdentity"`
		} `yaml:"backends"`
	}
	if err := node.Decode(&h); err != nil {
		return false, err
	}
	if h.ForwardIdentity {
		return true, nil
	}
	for _, b := range h.Backends {
		if b.ForwardIdentity {
			return true, nil
		}
	}
	return false, nil
}

func buildTerminal(rt route.Route, reg *registry.Registry) (http.Handler, error) {
	m, err := reg.Build(config.KindTerminalHandler, rt.Handler.Type, registry.RawConfig{Node: rt.Handler.Config})
	if err != nil {
		return nil, fmt.Errorf("route %q: %w", rt.Name, err)
	}
	h, ok := m.(http.Handler)
	if !ok {
		return nil, fmt.Errorf("route %q: handler %q is not an http.Handler", rt.Name, rt.Handler.Type)
	}
	return h, nil
}

// resolvePlugins selects the instances whose selector matches the route labels,
// orders them by document order, and instantiates them as middlewares.
func resolvePlugins(kind string, all []PluginInstance, labels map[string]string, reg *registry.Registry) ([]chain.Middleware, error) {
	var matched []PluginInstance
	for _, pi := range all {
		if pi.Selector.Matches(labels) {
			matched = append(matched, pi)
		}
	}
	// Sort by document order. matched is already in document order today (Parse
	// appends in range order), but sorting makes the ordering contract explicit.
	sort.Slice(matched, func(i, j int) bool { return matched[i].Order < matched[j].Order })

	out := make([]chain.Middleware, 0, len(matched))
	for _, pi := range matched {
		m, err := reg.Build(kind, pi.Type, registry.RawConfig{Node: pi.Config})
		if err != nil {
			return nil, fmt.Errorf("%s %q: %w", kind, pi.Name, err)
		}
		mw, ok := m.(chain.Middleware)
		if !ok {
			return nil, fmt.Errorf("%s %q (type %q) is not a Middleware", kind, pi.Name, pi.Type)
		}
		out = append(out, mw)
	}
	return out, nil
}
