package handler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/depthmark/github-sts/internal/github"
	"github.com/depthmark/github-sts/internal/metrics"
	"github.com/depthmark/github-sts/internal/oidc"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

// TestExchange_LabelsHoldOnlyVerifiedValues stops an exchange at each step,
// then repeats it with 50 invented scopes, identities and Apps. A valid token
// does not make those safe as labels: anyone with a GitHub account can get one
// from GitHub Actions.
func TestExchange_LabelsHoldOnlyVerifiedValues(t *testing.T) {
	const unknown = "unknown"
	refuse := func(err error) func(*ExchangeHandler, *mockExchangeApp, *mockPolicyLoader) {
		return func(h *ExchangeHandler, _ *mockExchangeApp, _ *mockPolicyLoader) {
			h.validator = func(context.Context, string, []string) (oidc.Claims, error) { return nil, err }
		}
	}
	tests := []struct {
		name   string
		app    string // requested App, "test-app" when empty
		change func(h *ExchangeHandler, app *mockExchangeApp, loader *mockPolicyLoader)
		result string
		labels [4]string // github_app, scope, identity, issuer
	}{
		{
			name: "token refused", change: refuse(errors.New("refused")),
			result: "oidc_invalid", labels: [4]string{unknown, unknown, unknown, unknown},
		},
		{
			name: "issuer keys unavailable", change: refuse(oidc.ErrIssuerUnavailable),
			result: "oidc_unavailable", labels: [4]string{unknown, unknown, unknown, unknown},
		},
		{
			name: "wrong server audience",
			change: func(h *ExchangeHandler, _ *mockExchangeApp, _ *mockPolicyLoader) {
				h.requiredAudience = "https://other.example.com"
			},
			result: "policy_denied", labels: [4]string{unknown, unknown, unknown, oidc.GitHubActionsIssuer},
		},
		{
			name: "replay",
			change: func(h *ExchangeHandler, _ *mockExchangeApp, _ *mockPolicyLoader) {
				h.jtiCache = &mockJTICache{isNew: false}
			},
			result: "jti_replay", labels: [4]string{unknown, unknown, unknown, oidc.GitHubActionsIssuer},
		},
		{
			name: "unknown app", app: "invented",
			result: "unknown_error", labels: [4]string{unknown, unknown, unknown, oidc.GitHubActionsIssuer},
		},
		{
			name: "target not resolved",
			change: func(_ *ExchangeHandler, app *mockExchangeApp, _ *mockPolicyLoader) {
				app.resolveErr = errors.New("not found")
			},
			result: "github_error", labels: [4]string{"test-app", unknown, unknown, oidc.GitHubActionsIssuer},
		},
		{
			name: "policy not found",
			change: func(_ *ExchangeHandler, _ *mockExchangeApp, loader *mockPolicyLoader) {
				loader.pol = nil
			},
			result: "policy_not_found", labels: [4]string{"test-app", unknown, unknown, oidc.GitHubActionsIssuer},
		},
		{
			name: "policy invalid",
			change: func(_ *ExchangeHandler, _ *mockExchangeApp, loader *mockPolicyLoader) {
				loader.pol.Permissions = nil
			},
			result: "trust_policy_invalid", labels: [4]string{"test-app", unknown, unknown, oidc.GitHubActionsIssuer},
		},
		{
			name: "denied by its policy",
			change: func(_ *ExchangeHandler, _ *mockExchangeApp, loader *mockPolicyLoader) {
				loader.pol.Audience = "https://other.example.com"
			},
			result: "policy_denied", labels: [4]string{"test-app", "org/target", "ci", oidc.GitHubActionsIssuer},
		},
		{
			name:   "success",
			result: "success", labels: [4]string{"test-app", "org/target", "ci", oidc.GitHubActionsIssuer},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Every metric the server registers, so a new one is covered too.
			registry := prometheus.NewRegistry()
			previous := prometheus.DefaultRegisterer
			prometheus.DefaultRegisterer = registry
			t.Cleanup(func() { prometheus.DefaultRegisterer = previous })
			metrics.Register()
			metrics.TokenExchangesTotal.Reset()
			gather := func() (exchanges []*dto.Metric, total int) {
				families, err := registry.Gather()
				if err != nil {
					t.Fatalf("Gather() error: %v", err)
				}
				for _, family := range families {
					total += len(family.GetMetric())
					if family.GetName() == "githubsts_token_exchanges_total" {
						exchanges = family.GetMetric()
					}
				}
				return exchanges, total
			}

			app := &mockExchangeApp{target: github.TargetIdentity{
				Scope: "org/target", Owner: "org", OwnerID: "1001", Repository: "target", RepositoryID: "3001",
			}}
			loader := &mockPolicyLoader{pol: validExchangePolicy("2001", "3001")}
			auditLog := &recordingAuditLogger{}
			h := authorizedExchangeHandler(app, loader, auditLog)
			h.slogger = slog.New(slog.DiscardHandler)
			if tt.change != nil {
				tt.change(h, app, loader)
			}
			appName := tt.app
			if appName == "" {
				appName = "test-app"
			}
			exchange := func(scope, identity, appName string) {
				req := httptest.NewRequest(http.MethodGet, "/sts/exchange?scope="+scope+"&identity="+identity+"&app="+appName, nil)
				req.Header.Set("Authorization", "Bearer accepted")
				h.ServeHTTP(httptest.NewRecorder(), req)
				if event := auditLog.lastEvent(); event.Scope != scope || event.Identity != identity {
					t.Errorf("audit event holds scope %q and identity %q, want the raw %q and %q", event.Scope, event.Identity, scope, identity)
				}
			}

			exchange("org/target", "ci", appName)
			exchanges, before := gather()
			if len(exchanges) != 1 {
				t.Fatalf("one exchange made %d series, want 1", len(exchanges))
			}
			got := map[string]string{}
			for _, label := range exchanges[0].GetLabel() {
				got[label.GetName()] = label.GetValue()
			}
			if labels := [4]string{got["github_app"], got["scope"], got["identity"], got["issuer"]}; labels != tt.labels || got["result"] != tt.result {
				t.Errorf("result %q with github_app, scope, identity, issuer %q; want %q with %q", got["result"], labels, tt.result, tt.labels)
			}

			if tt.labels[2] != unknown {
				return // the policy exists, so its scope and identity are a real, bounded set
			}
			for i := range 50 {
				invented := appName
				if tt.app != "" {
					invented = fmt.Sprintf("%s%d", tt.app, i)
				}
				exchange(fmt.Sprintf("org/invented%d", i), fmt.Sprintf("invented%d", i), invented)
			}
			if _, after := gather(); after != before {
				t.Errorf("50 invented requests took the metrics from %d series to %d", before, after)
			}
		})
	}
}
