package auth

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/paulopiriquito/hog/v2/chain"
	"github.com/paulopiriquito/hog/v2/idp"
	"github.com/paulopiriquito/hog/v2/session"
)

// BearerVerifier validates a Bearer access token and fetches userinfo. idp.IdP
// satisfies it; tests use a narrow fake. VerifyAccessToken must return a non-nil
// error on failure (a nil Identity is treated as an invalid token, fail-closed).
type BearerVerifier interface {
	VerifyAccessToken(ctx context.Context, rawJWT string) (*idp.Identity, error)
	UserInfo(ctx context.Context, accessToken string) (map[string]any, error)
}

type bearerErrKey struct{}

// withBearerError marks the context: a Bearer token was present but failed
// verification (so AuthGate can answer with error="invalid_token").
func withBearerError(ctx context.Context) context.Context {
	return context.WithValue(ctx, bearerErrKey{}, true)
}

func hasBearerError(ctx context.Context) bool {
	v, _ := ctx.Value(bearerErrKey{}).(bool)
	return v
}

// bearerChallenge is the WWW-Authenticate value for a Service 401.
func bearerChallenge(ctx context.Context) string {
	if hasBearerError(ctx) {
		return `Bearer error="invalid_token"`
	}
	return "Bearer"
}

// userInfoFunc fetches userinfo from the IdP that verified a token.
type userInfoFunc func(ctx context.Context, accessToken string) (map[string]any, error)

// bearerResolve verifies a Bearer access token and returns its identity plus
// the userinfo fetcher of the IdP that verified it. Identity.Provider, when
// set, names that IdP.
type bearerResolve func(ctx context.Context, token string) (*idp.Identity, userInfoFunc, error)

// BearerGate resolves an Authorization: Bearer access token into a request-context
// Principal (token claims first, userinfo fallback) against a single verifier. It
// skips when a Principal is already present (cookie wins) or no Bearer header is
// sent. A token whose subject cannot be resolved — neither `sub` nor the
// configured `subjectClaim` — marks the context (invalid_token) and proceeds
// unauthenticated. Tokens are never logged. The Principal's IdP is left empty on
// this path: a lone verifier's Identity.Provider is discarded.
func BearerGate(v BearerVerifier, idCfg session.IdentityConfig, logger *slog.Logger) chain.Middleware {
	return bearerGate(func(ctx context.Context, token string) (*idp.Identity, userInfoFunc, error) {
		id, err := v.VerifyAccessToken(ctx, token)
		if id != nil && id.Provider != "" {
			// Only idp.Set vouches for an IdP name. Copy: the verifier may share id.
			unnamed := *id
			unnamed.Provider = ""
			id = &unnamed
		}
		return id, v.UserInfo, err
	}, idCfg, logger)
}

// BearerGateSet is BearerGate for a gateway with several IdPs: the token is
// verified by the IdP that issues it (see idp.Set.VerifyAccessToken), userinfo
// is fetched from that same IdP, and the Principal records its name.
func BearerGateSet(set *idp.Set, idCfg session.IdentityConfig, logger *slog.Logger) chain.Middleware {
	return bearerGate(func(ctx context.Context, token string) (*idp.Identity, userInfoFunc, error) {
		id, err := set.VerifyAccessToken(ctx, token)
		if err != nil || id == nil {
			return nil, nil, err
		}
		provider, ok := set.Get(id.Provider)
		if !ok {
			return nil, nil, idp.ErrNoMatchingIdP
		}
		return id, provider.UserInfo, nil
	}, idCfg, logger)
}

func bearerGate(resolve bearerResolve, idCfg session.IdentityConfig, logger *slog.Logger) chain.Middleware {
	if logger == nil {
		logger = slog.Default()
	}
	return chain.Func(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, ok := session.FromContext(r.Context()); ok {
				next.ServeHTTP(w, r) // cookie already authenticated
				return
			}
			token, ok := parseBearer(r.Header.Get("Authorization"))
			if !ok {
				next.ServeHTTP(w, r)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
			defer cancel()
			id, fetchUserInfo, err := resolve(ctx, token)
			if err != nil || id == nil {
				// invalid token ⇒ no valid principal (fail-closed)
				r = r.WithContext(withBearerError(r.Context()))
				next.ServeHTTP(w, r)
				return
			}
			// Without a configured subject claim the subject can only come from `sub`;
			// an empty one can never be recovered, so fail closed without calling userinfo.
			if (idCfg.SubjectClaim == "" || idCfg.SubjectClaim == "sub") && id.Subject == "" {
				r = r.WithContext(withBearerError(r.Context()))
				next.ServeHTTP(w, r)
				return
			}
			var userinfo map[string]any
			if session.NeedUserInfoForToken(idCfg, id.Claims) {
				if ui, uerr := fetchUserInfo(ctx, token); uerr != nil {
					logger.Error("auth: bearer userinfo failed; proceeding token-only", "err", uerr) // never log the token
				} else {
					userinfo = ui
				}
			}
			p := session.NewPrincipal(id.Subject, id.Claims, userinfo, token, idCfg)
			if p.Subject == "" {
				// no subject from the token nor from the configured claim ⇒ no principal (fail-closed)
				r = r.WithContext(withBearerError(r.Context()))
				next.ServeHTTP(w, r)
				return
			}
			p.IdP = id.Provider
			r = r.WithContext(session.WithPrincipal(r.Context(), p))
			next.ServeHTTP(w, r)
		})
	})
}

// parseBearer extracts the token from an "Authorization: Bearer <token>" header
// (scheme is case-insensitive per RFC 7235). Returns false when absent/empty.
func parseBearer(h string) (string, bool) {
	const prefix = "bearer "
	if len(h) < len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return "", false
	}
	token := strings.TrimSpace(h[len(prefix):])
	if token == "" {
		return "", false
	}
	return token, true
}
