package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/paulopiriquito/hog/v2/idp"
	"github.com/paulopiriquito/hog/v2/session"
	"golang.org/x/oauth2"
)

// loginCookie prefixes the transient login cookies. Each sign-in gets its own,
// named after its state, so two sign-ins in flight at once (two tabs, or a tab
// and a request the person never sees) cannot overwrite each other.
const loginCookie = "hog_login"
const loginTTL = 600 // seconds

// maxLoginFlows bounds the login cookies a browser carries at once. Every
// abandoned sign-in leaves one behind for loginTTL; at this many, a new sign-in
// clears the others so the Cookie header stays small.
const maxLoginFlows = 5

// loginCookieName names the login cookie of the sign-in that issued state.
func loginCookieName(state string) string {
	sum := sha256.Sum256([]byte(state))
	return loginCookie + "_" + hex.EncodeToString(sum[:8])
}

// loginCookies returns the login cookies on r, including a plain hog_login one
// written before sign-ins had their own.
func loginCookies(r *http.Request) []*http.Cookie {
	var out []*http.Cookie
	for _, c := range r.Cookies() {
		if c.Name == loginCookie || strings.HasPrefix(c.Name, loginCookie+"_") {
			out = append(out, c)
		}
	}
	return out
}

func expireLoginCookie(w http.ResponseWriter, r *http.Request, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", HttpOnly: true,
		Secure: secure(r), SameSite: http.SameSiteLaxMode, MaxAge: -1})
}

// Handlers serves the browser auth endpoints.
type Handlers struct {
	idps   *idp.Set
	sess   session.Manager
	sealer *session.Sealer
	cfg    Config
	scfg   session.Config
	idCfg  session.IdentityConfig
	log    *slog.Logger
}

// NewHandlers builds the auth endpoint handlers for a single IdP.
func NewHandlers(i idp.IdP, s session.Manager, sealer *session.Sealer, cfg Config, scfg session.Config, idCfg session.IdentityConfig) *Handlers {
	return NewHandlersSet(idp.Single(i), s, sealer, cfg, scfg, idCfg)
}

// NewHandlersSet builds the auth endpoint handlers for a set of IdPs: Login
// picks one by the idp query parameter, CallbackFor serves each one's callback.
func NewHandlersSet(set *idp.Set, s session.Manager, sealer *session.Sealer, cfg Config, scfg session.Config, idCfg session.IdentityConfig) *Handlers {
	return &Handlers{idps: set, sess: s, sealer: sealer, cfg: cfg, scfg: scfg, idCfg: idCfg, log: slog.Default()}
}

func randToken() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func secure(r *http.Request) bool {
	if p := r.Header.Get("X-Forwarded-Proto"); p != "" {
		return p == "https"
	}
	return true
}

// Login starts the OIDC flow against the IdP named by the idp query parameter
// (the default IdP when absent): seal transient state, redirect to the IdP.
func (h *Handlers) Login(w http.ResponseWriter, r *http.Request) {
	name, provider, ok := h.idps.Login(r.URL.Query().Get("idp"))
	if !ok {
		http.Error(w, "unknown identity provider", http.StatusBadRequest)
		return
	}
	ls := loginState{
		State:    randToken(),
		Nonce:    randToken(),
		ReturnTo: safeReturnTo(r.URL.Query().Get("return_to")),
		IdP:      name,
	}
	if provider.UsesPKCE() {
		ls.Verifier = oauth2.GenerateVerifier()
	}
	sealed, err := sealLoginState(h.sealer, ls)
	if err != nil {
		h.log.Error("auth: seal login state", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if flows := loginCookies(r); len(flows) >= maxLoginFlows {
		for _, c := range flows {
			expireLoginCookie(w, r, c.Name)
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name: loginCookieName(ls.State), Value: sealed, Path: "/", HttpOnly: true,
		Secure: secure(r), SameSite: http.SameSiteLaxMode, MaxAge: loginTTL,
	})
	http.Redirect(w, r, provider.AuthCodeURL(ls.State, ls.Nonce, ls.Verifier), http.StatusFound)
}

// Callback completes a sign-in started against the default IdP. It is the
// callback of a single-IdP gateway; with several IdPs mount CallbackFor.
func (h *Handlers) Callback(w http.ResponseWriter, r *http.Request) {
	name, _, _ := h.idps.Default()
	h.callback(w, r, name)
}

// CallbackFor returns the callback handler of the named IdP: mount it at the
// path of that IdP's redirectURL.
func (h *Handlers) CallbackFor(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { h.callback(w, r, name) }
}

// callback completes the OIDC flow for the IdP named name: verify state,
// exchange the code at that IdP, build the session.
func (h *Handlers) callback(w http.ResponseWriter, r *http.Request, name string) {
	q := r.URL.Query()
	state := q.Get("state")
	// A cookie written before sign-ins had their own is still read, so a
	// sign-in in flight across an upgrade completes.
	raw, err := r.Cookie(loginCookieName(state))
	if err != nil {
		raw, err = r.Cookie(loginCookie)
	}
	if err != nil {
		h.rejectCallback(w, r, "login session expired; please restart sign-in")
		return
	}
	ls, err := openLoginState(h.sealer, raw.Value)
	if err != nil {
		h.rejectCallback(w, r, "login session invalid; please restart sign-in")
		return
	}
	// A sign-in is redeemed only at the callback of the IdP it was started
	// against; otherwise one provider's authorization code would be sent to
	// another provider's token endpoint. State sealed before sign-ins recorded
	// their IdP names none, and is accepted only where a single IdP can log
	// anyone in, so a sign-in in flight across an upgrade still completes. That
	// holds whatever name this callback was mounted under.
	var foreign bool
	if ls.IdP == "" {
		foreign = len(h.idps.LoginNames()) != 1
	} else {
		foreign = ls.IdP != name
	}
	if foreign {
		h.rejectCallback(w, r, "login session invalid; please restart sign-in")
		return
	}
	name, provider, ok := h.idps.Login(name)
	if !ok {
		http.Error(w, "unknown identity provider", http.StatusBadRequest)
		return
	}
	if q.Get("error") != "" {
		http.Error(w, "identity provider returned an error", http.StatusBadRequest)
		return
	}
	code := q.Get("code")
	if code == "" || subtle.ConstantTimeCompare([]byte(state), []byte(ls.State)) != 1 {
		h.rejectCallback(w, r, "invalid authentication response")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	tokens, identity, err := provider.Exchange(ctx, code, ls.Verifier, ls.Nonce)
	if err != nil {
		h.log.Error("auth: token exchange", "idp", name, "err", err)
		http.Error(w, "authentication failed", http.StatusBadGateway)
		return
	}
	if tokens == nil || identity == nil {
		h.log.Error("auth: token exchange returned no tokens or identity", "idp", name)
		http.Error(w, "authentication failed", http.StatusBadGateway)
		return
	}
	var userinfo map[string]any
	if NeedsUserInfo(h.idCfg) {
		userinfo, err = provider.UserInfo(ctx, tokens.AccessToken)
		if err != nil {
			h.log.Error("auth: userinfo", "idp", name, "err", err)
			http.Error(w, "authentication failed", http.StatusBadGateway)
			return
		}
	}
	// A connector may hand the same Identity to concurrent callers.
	id := *identity
	id.Provider = name
	if err := h.sess.Issue(w, r, &id, userinfo, tokens); err != nil {
		h.log.Error("auth: write session", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	// Single-use: expire this sign-in's login cookie.
	expireLoginCookie(w, r, raw.Name)
	http.Redirect(w, r, ls.ReturnTo, http.StatusFound)
}

// rejectCallback answers a callback that cannot be matched to its sign-in. When
// the browser already holds a valid session another sign-in finished first, so
// the person goes on to the app instead of to an error page. Nothing from the
// callback is used on that path: no code is exchanged and no session is issued.
func (h *Handlers) rejectCallback(w http.ResponseWriter, r *http.Request, msg string) {
	if _, err := h.sess.Read(r); err == nil {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	http.Error(w, msg, http.StatusBadRequest)
}

// Logout clears the HOG session and redirects to the post-logout page. HOG-only
// logout: the IdP session is not touched.
func (h *Handlers) Logout(w http.ResponseWriter, r *http.Request) {
	h.sess.Clear(w, r)
	http.Redirect(w, r, h.scfg.PostLogoutRedirect, http.StatusFound)
}
