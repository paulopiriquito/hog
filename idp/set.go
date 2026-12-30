package idp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ErrNoMatchingIdP is returned by Set.VerifyAccessToken when no configured
// connector declares the token's issuer (and none is issuer-agnostic).
var ErrNoMatchingIdP = errors.New("idp: no configured IdP accepts this token's issuer")

// Named is one configured connector and the metadata.name of its resource.
type Named struct {
	Name string
	IdP  IdP
}

// Set is the ordered collection of configured IdP connectors. Order is
// document order: it decides the default IdP and the order issuer-agnostic
// connectors are tried in. A Set is immutable after NewSet.
type Set struct {
	entries []Named
	byName  map[string]IdP
	def     string
	hasDef  bool
}

// NewSet validates entries and resolves the default login IdP. defaultName may
// be empty, in which case the first login-capable (not verification-only)
// connector is the default; a set with no login-capable connector has none.
func NewSet(entries []Named, defaultName string) (*Set, error) {
	if len(entries) == 0 {
		return nil, errors.New("idp: a set needs at least one IdP")
	}
	s := &Set{entries: append([]Named(nil), entries...), byName: make(map[string]IdP, len(entries))}
	for _, e := range s.entries {
		if e.IdP == nil {
			return nil, fmt.Errorf("idp %q: connector is nil", e.Name)
		}
		if e.Name == "" && len(s.entries) > 1 {
			return nil, errors.New("idp: metadata.name is required on every IdP resource when more than one is configured")
		}
		if _, dup := s.byName[e.Name]; dup {
			return nil, fmt.Errorf("idp %q: duplicate IdP name", e.Name)
		}
		s.byName[e.Name] = e.IdP
	}
	if defaultName != "" {
		p, ok := s.byName[defaultName]
		if !ok {
			return nil, fmt.Errorf("auth.defaultIdP %q names no IdP resource", defaultName)
		}
		if IsVerificationOnly(p) {
			return nil, fmt.Errorf("auth.defaultIdP %q is declared verificationOnly, so it cannot start a login flow", defaultName)
		}
		s.def, s.hasDef = defaultName, true
		return s, nil
	}
	for _, e := range s.entries {
		if !IsVerificationOnly(e.IdP) {
			s.def, s.hasDef = e.Name, true
			break
		}
	}
	return s, nil
}

// Single wraps one connector as a nameless one-entry Set, for callers that
// wire the auth handlers by hand with a single IdP. A nil p yields a nil Set.
func Single(p IdP) *Set {
	if p == nil {
		return nil
	}
	s, _ := NewSet([]Named{{IdP: p}}, "") // one non-nil nameless entry never fails
	return s
}

// Len is the number of configured connectors. Like every read method of Set,
// it treats a nil Set as an empty one.
func (s *Set) Len() int {
	if s == nil {
		return 0
	}
	return len(s.entries)
}

// Get returns the connector named name.
func (s *Set) Get(name string) (IdP, bool) {
	if s == nil {
		return nil, false
	}
	p, ok := s.byName[name]
	return p, ok
}

// Default returns the default login connector and its name.
func (s *Set) Default() (string, IdP, bool) {
	if s == nil || !s.hasDef {
		return "", nil, false
	}
	return s.def, s.byName[s.def], true
}

// Login resolves the connector a sign-in runs against: the named one, or the
// default when name is empty. It reports false for an unknown name, a
// verification-only connector, or an empty name when there is no default.
func (s *Set) Login(name string) (string, IdP, bool) {
	if name == "" {
		return s.Default()
	}
	if s == nil {
		return "", nil, false
	}
	p, ok := s.byName[name]
	if !ok || IsVerificationOnly(p) {
		return "", nil, false
	}
	return name, p, true
}

// Names lists every connector name in document order.
func (s *Set) Names() []string {
	if s == nil {
		return nil
	}
	out := make([]string, 0, len(s.entries))
	for _, e := range s.entries {
		out = append(out, e.Name)
	}
	return out
}

// LoginNames lists the names of the login-capable connectors in document order.
func (s *Set) LoginNames() []string {
	if s == nil {
		return nil
	}
	out := make([]string, 0, len(s.entries))
	for _, e := range s.entries {
		if !IsVerificationOnly(e.IdP) {
			out = append(out, e.Name)
		}
	}
	return out
}

// VerifyAccessToken verifies a Bearer access token against the connector that
// issues it and returns a copy of its Identity stamped with that connector's
// name. The connector's own Identity is not modified.
//
// A set with exactly one connector hands it every token, unfiltered, so a
// single-IdP gateway accepts exactly what that connector accepts.
//
// With several, the token's iss claim is read WITHOUT verification, and only to
// choose which connectors to ask: one that declares a non-empty issuer
// (IssuerAware) is skipped unless it matches. The match is an exact string
// comparison, so an issuer alias the connector's own verifier would accept (for
// example Google's scheme-less accounts.google.com) does not select it. Every
// connector that is asked still performs its own full verification, so a forged
// iss selects a verifier that then rejects the token.
func (s *Set) VerifyAccessToken(ctx context.Context, raw string) (*Identity, error) {
	if s == nil {
		return nil, ErrNoMatchingIdP
	}
	filter := len(s.entries) > 1
	var iss string
	if filter {
		iss = tokenIssuer(raw)
	}
	err := ErrNoMatchingIdP
	for _, e := range s.entries {
		if ia, ok := e.IdP.(IssuerAware); filter && ok {
			if want := ia.Issuer(); want != "" && want != iss {
				continue
			}
		}
		id, verr := e.IdP.VerifyAccessToken(ctx, raw)
		if verr != nil {
			err = verr
			continue
		}
		if id == nil {
			continue
		}
		// A connector may hand the same Identity to concurrent callers.
		out := *id
		out.Provider = e.Name
		return &out, nil
	}
	return nil, err
}

// tokenIssuer returns the unverified iss claim of a compact JWT, or "" when raw
// is not a three-part JWT with a JSON payload.
func tokenIssuer(raw string) string {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Iss string `json:"iss"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return ""
	}
	return claims.Iss
}
