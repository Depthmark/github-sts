package handler

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/depthmark/github-sts/internal/bundle"
	"github.com/depthmark/github-sts/internal/github"
	"github.com/depthmark/github-sts/internal/jti"
	"github.com/depthmark/github-sts/internal/oidc"
	"github.com/depthmark/github-sts/internal/policy"
)

// TestExchange_FinalAnswerUsesUpTheToken presents one OIDC token twice, the
// second time for another identity, for every error code. Once the JTI is
// reserved, a success or a 4xx uses the token up, and only a 5xx gives it
// back (ADR 0024).
func TestExchange_FinalAnswerUsesUpTheToken(t *testing.T) {
	const target = "/sts/exchange?scope=org/target&identity=ci&app=test-app"

	type setup struct {
		h       *ExchangeHandler
		app     *mockExchangeApp
		loader  *mockPolicyLoader
		bundles *spyManager
	}
	refuseToken := func(err error) func(*setup) {
		return func(s *setup) {
			s.h.validator = func(context.Context, string, []string) (oidc.Claims, error) { return nil, err }
		}
	}
	failBundle := func(err error) func(*setup) {
		return func(s *setup) { s.bundles.enabled, s.bundles.err = true, err }
	}

	tests := []struct {
		name   string
		method string // GET when empty
		target string // the valid request when empty
		setup  func(*setup)
		status int
		code   string
		usedUp bool
	}{
		{name: "success", status: http.StatusOK, usedUp: true},

		// 4xx after the JTI is reserved: the token is used up.
		{name: "app unknown", target: strings.Replace(target, "test-app", "nope", 1), status: http.StatusForbidden, code: CodeAppUnknown, usedUp: true},
		{name: "issuer not enabled", setup: func(s *setup) {
			claims := enterpriseClaims()
			s.h.validator = func(context.Context, string, []string) (oidc.Claims, error) { return claims, nil }
			s.h.SetGitHubIssuers([]oidc.GitHubIssuer{{Issuer: testEnterpriseIssuer, Instance: oidc.GitHubDotComInstance, Apps: []string{"other-app"}}})
		}, status: http.StatusForbidden, code: CodeIssuerNotEnabled, usedUp: true},
		{name: "scope not canonical", setup: func(s *setup) { s.app.resolveErr = github.ErrTargetScopeNotCanonical }, status: http.StatusBadRequest, code: CodeBadRequest, usedUp: true},
		{name: "policy not found", setup: func(s *setup) { s.loader.pol = nil }, status: http.StatusForbidden, code: CodePolicyNotFound, usedUp: true},
		{name: "policy does not load", setup: func(s *setup) { s.loader.err = &policy.ValidationError{Err: errors.New("malformed")} }, status: http.StatusForbidden, code: CodeTrustPolicyInvalid, usedUp: true},
		{name: "policy breaks the contract", setup: func(s *setup) { s.loader.pol.ClaimPattern = nil }, status: http.StatusForbidden, code: CodeTrustPolicyInvalid, usedUp: true},
		{name: "policy audience differs", setup: func(s *setup) { s.loader.pol.Audience = "https://other.test" }, status: http.StatusForbidden, code: CodeAudienceMismatch, usedUp: true},
		{name: "claims do not match", setup: func(s *setup) { s.loader.pol.ClaimPattern["ref"] = "refs/heads/other" }, status: http.StatusForbidden, code: CodePolicyDenied, usedUp: true},
		{name: "source repository differs", setup: func(s *setup) { s.loader.pol = validExchangePolicy("9999", "3001") }, status: http.StatusForbidden, code: CodePolicyDenied, usedUp: true},
		{name: "permission above the policy", target: target + "&permission=contents:write", status: http.StatusBadRequest, code: CodeBadRequest, usedUp: true},
		{name: "bundle denies", setup: func(s *setup) { s.bundles.enabled = true }, status: http.StatusForbidden, code: CodeOrgPolicyDenied, usedUp: true},

		// 4xx before the JTI is reserved: nothing is used up, and nothing
		// reaches GitHub.
		{name: "malformed request", target: "/sts/exchange?scope=org/target", status: http.StatusBadRequest, code: CodeBadRequest},
		{name: "method not allowed", method: http.MethodPut, status: http.StatusMethodNotAllowed, code: CodeMethodNotAllowed},
		{name: "token invalid", setup: refuseToken(errors.New("bad signature")), status: http.StatusForbidden, code: CodeOIDCInvalid},
		{name: "identity claims invalid", setup: func(s *setup) {
			s.h.validator = func(context.Context, string, []string) (oidc.Claims, error) {
				return oidc.Claims{"iss": oidc.GitHubActionsIssuer, "jti": "no-ids"}, nil
			}
		}, status: http.StatusForbidden, code: CodeGitHubIdentityInvalid},
		{name: "server audience differs", setup: func(s *setup) { s.h.requiredAudience = "https://other.test" }, status: http.StatusForbidden, code: CodeAudienceMismatch},

		// 5xx: the token is judged again.
		{name: "issuer unavailable", setup: refuseToken(oidc.ErrIssuerUnavailable), status: http.StatusServiceUnavailable, code: CodeOIDCUnavailable},
		{name: "JTI cache fails", setup: func(s *setup) { s.h.jtiCache = &mockJTICache{reserveErr: errors.New("redis down")} }, status: http.StatusInternalServerError, code: CodeInternal},
		{name: "no app configured", target: strings.Replace(target, "&app=test-app", "", 1), setup: func(s *setup) { s.h.appProviders = nil }, status: http.StatusInternalServerError, code: CodeInternal},
		{name: "target resolution fails", setup: func(s *setup) { s.app.resolveErr = errors.New("HTTP 500") }, status: http.StatusBadGateway, code: CodeUpstream},
		{name: "policy read fails", setup: func(s *setup) { s.loader.err = errors.New("HTTP 500") }, status: http.StatusBadGateway, code: CodeUpstream},
		{name: "mint fails", setup: func(s *setup) { s.app.mintErr = errors.New("HTTP 500") }, status: http.StatusBadGateway, code: CodeUpstream},
		{name: "bundle stale", setup: failBundle(bundle.ErrBundleStale), status: http.StatusServiceUnavailable, code: CodeBundleStale},
		{name: "bundle unavailable", setup: failBundle(bundle.ErrBundleUnavailable), status: http.StatusServiceUnavailable, code: CodeBundleUnavailable},
		{name: "bundle evaluation fails", setup: failBundle(errors.New("timeout")), status: http.StatusServiceUnavailable, code: CodeBundleEvaluationFailed},
	}

	covered := map[string]bool{CodeReplay: true} // asserted by every usedUp case
	for _, tt := range tests {
		covered[tt.code] = true
		t.Run(tt.name, func(t *testing.T) {
			s := &setup{app: targetApp(), loader: &mockPolicyLoader{pol: validExchangePolicy("2001", "3001")}, bundles: &spyManager{}}
			s.h = authorizedExchangeHandler(s.app, s.loader, &recordingAuditLogger{})
			s.h.slogger = discardSlogger()
			s.h.bundleManager = s.bundles
			cache := jti.NewInMemoryCache(time.Minute)
			t.Cleanup(cache.Stop)
			s.h.jtiCache = cache
			if tt.setup != nil {
				tt.setup(s)
			}

			method, url := tt.method, tt.target
			if method == "" {
				method = http.MethodGet
			}
			if url == "" {
				url = target
			}
			present := func(url string) (w *httptest.ResponseRecorder, githubCalls int) {
				githubCallsBefore := s.app.resolveCalls + s.loader.loadCalls + s.app.mintCalls
				req := httptest.NewRequest(method, url, nil)
				req.Header.Set("Authorization", "Bearer accepted")
				w = httptest.NewRecorder()
				s.h.ServeHTTP(w, req)
				return w, s.app.resolveCalls + s.loader.loadCalls + s.app.mintCalls - githubCallsBefore
			}

			first, _ := present(url)
			assertErrorCode(t, first, tt.status, tt.code)

			second, githubCalls := present(strings.Replace(url, "identity=ci", "identity=other", 1))
			if tt.usedUp {
				assertErrorCode(t, second, http.StatusConflict, CodeReplay)
			} else {
				assertErrorCode(t, second, tt.status, tt.code)
			}
			if tt.status < http.StatusInternalServerError && githubCalls != 0 {
				t.Errorf("second use made %d GitHub calls, want 0", githubCalls)
			}
		})
	}

	for name, code := range codeConstants(t) {
		if strings.HasPrefix(name, "Code") && !covered[code] {
			t.Errorf("%s (%q) has no case: does it use the token up?", name, code)
		}
	}
}

// hangUpLoader disconnects the caller during the policy read, then finds no
// policy unless the read was cancelled with the caller.
type hangUpLoader struct {
	hangUp context.CancelFunc
	loads  int
}

func (l *hangUpLoader) Load(ctx context.Context, _ policy.LoadRequest) (*policy.TrustPolicy, error) {
	l.loads++
	l.hangUp()
	return nil, ctx.Err()
}

// TestExchange_HangUpDoesNotGiveTheTokenBack checks that a caller cannot avoid
// a refusal, and keep its token, by disconnecting before the answer.
func TestExchange_HangUpDoesNotGiveTheTokenBack(t *testing.T) {
	ctx, hangUp := context.WithCancel(t.Context())
	loader := &hangUpLoader{hangUp: hangUp}
	h := authorizedExchangeHandler(targetApp(), nil, &recordingAuditLogger{})
	h.policyLoader = loader
	h.slogger = discardSlogger()
	cache := jti.NewInMemoryCache(time.Minute)
	t.Cleanup(cache.Stop)
	h.jtiCache = cache

	present := func(ctx context.Context) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/sts/exchange?scope=org/target&identity=ci&app=test-app", nil)
		req.Header.Set("Authorization", "Bearer accepted")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}

	assertErrorCode(t, present(ctx), http.StatusForbidden, CodePolicyNotFound)
	assertErrorCode(t, present(t.Context()), http.StatusConflict, CodeReplay)
	if loader.loads != 1 {
		t.Errorf("got %d policy reads, want 1", loader.loads)
	}
}
