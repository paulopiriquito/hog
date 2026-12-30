package session

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/paulopiriquito/hog/v2/idp"
)

// Sentinel errors from Read.
var (
	ErrNoSession      = errors.New("session: no session cookie")
	ErrInvalidSession = errors.New("session: invalid session")
)

// sessionAAD domain-separates the session cookie from other sealed cookies
// (e.g. the auth package's login cookie) that share the same key.
var sessionAAD = []byte("hog/session/v1")

// Manager builds, persists, reads, and clears sessions. The cookie implementation
// is stateless; the server-side implementation arrives in statemanager.go (#5).
type Manager interface {
	Issue(w http.ResponseWriter, r *http.Request, idt *idp.Identity, userinfo map[string]any, tok *idp.Tokens) error
	Read(r *http.Request) (*Session, error)
	Clear(w http.ResponseWriter, r *http.Request)
}

type cookieManager struct {
	cfg    Config
	sealer *sealer
}

// NewManager builds the cookie-backed Manager (fail-fast on a bad key).
func NewManager(cfg Config) (Manager, error) {
	s, err := newSealer32(cfg.Key)
	if err != nil {
		return nil, err
	}
	return &cookieManager{cfg: cfg, sealer: s}, nil
}

// makeSession assembles the in-memory Session from a verified identity, optional
// userinfo, the tokens, and the request (for the fingerprint). Shared by the cookie manager and the upcoming state manager.
func makeSession(cfg Config, idt *idp.Identity, userinfo map[string]any, tok *idp.Tokens, r *http.Request) Session {
	now := time.Now()
	return Session{
		Subject:     resolveSubject(cfg.SubjectClaim, idt.Subject, idt.Claims, userinfo),
		Passport:    projectPassport(cfg.PassportClaims, idt.Claims, userinfo),
		Groups:      projectGroups(cfg.Groups, userinfo, idt.Claims),
		IdP:         idt.Provider,
		AccessToken: tok.AccessToken, // refresh token intentionally NOT stored in the cookie
		Expiry:      now.Add(cfg.TTL),
		IssuedAt:    now,
		Fingerprint: computeFingerprint(cfg.FingerprintHeaders, r),
	}
}

// admitIdP applies cfg.KnownIdPs to a session that was just read. It reports
// false when the session belongs to an IdP the gateway no longer configures. A
// session sealed before sessions recorded their IdP carries none: it is
// attributed to the sole known IdP when there is exactly one, and refused
// otherwise, because it cannot be told which provider vouched for the subject.
// In the server-side (state) manager the attribution may be persisted by the
// next silent refresh.
//
// With no known IdP there is no check, unless cfg.EnforceIdP says the empty set
// is authoritative (a gateway assembled with no IdP resource): a session that
// names an IdP is then refused, since the gateway vouches for none, and one
// that names none is admitted unchanged.
func admitIdP(cfg Config, s *Session) bool {
	if len(cfg.KnownIdPs) == 0 {
		return !cfg.EnforceIdP || s.IdP == ""
	}
	if s.IdP == "" {
		if len(cfg.KnownIdPs) != 1 {
			return false
		}
		s.IdP = cfg.KnownIdPs[0]
		return true
	}
	return slices.Contains(cfg.KnownIdPs, s.IdP)
}

func (m *cookieManager) Issue(w http.ResponseWriter, r *http.Request, idt *idp.Identity, userinfo map[string]any, tok *idp.Tokens) error {
	s := makeSession(m.cfg, idt, userinfo, tok, r)
	payload, err := json.Marshal(&s)
	if err != nil {
		return err
	}
	value, err := m.sealer.seal(payload, sessionAAD)
	if err != nil {
		return err
	}
	secure := secureFromRequest(r)
	clearChunkedCookie(w, r, m.cfg.CookieName, secure) // drop stale chunks from a larger prior session
	writeChunkedCookie(w, m.cfg.CookieName, value, secure)
	return nil
}

func (m *cookieManager) Read(r *http.Request) (*Session, error) {
	value, ok := readChunkedCookie(r, m.cfg.CookieName)
	if !ok {
		return nil, ErrNoSession
	}
	payload, err := m.sealer.open(value, sessionAAD)
	if err != nil {
		return nil, ErrInvalidSession
	}
	var s Session
	if err := json.Unmarshal(payload, &s); err != nil {
		return nil, ErrInvalidSession
	}
	if s.Expired() {
		return nil, ErrInvalidSession
	}
	if !fingerprintEqual(s.Fingerprint, computeFingerprint(m.cfg.FingerprintHeaders, r)) {
		return nil, ErrInvalidSession
	}
	if !admitIdP(m.cfg, &s) {
		return nil, ErrInvalidSession
	}
	return &s, nil
}

func (m *cookieManager) Clear(w http.ResponseWriter, r *http.Request) {
	clearChunkedCookie(w, r, m.cfg.CookieName, secureFromRequest(r))
}

// secureFromRequest reports whether the external scheme is https. HOG sits behind
// a TLS-terminating LB, so trust X-Forwarded-Proto; default secure when unknown.
func secureFromRequest(r *http.Request) bool {
	if p := r.Header.Get("X-Forwarded-Proto"); p != "" {
		return p == "https"
	}
	return true // default secure: HOG runs behind a TLS-terminating LB
}
