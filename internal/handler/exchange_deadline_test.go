package handler

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/depthmark/github-sts/internal/audit"
	"github.com/depthmark/github-sts/internal/bundle"
	"github.com/depthmark/github-sts/internal/github"
	"github.com/depthmark/github-sts/internal/jti"
	"github.com/depthmark/go-ghkit"
)

// slowGitHub is a transport to a GitHub that never answers until answers is
// set. It records when each request started.
type slowGitHub struct {
	answers bool
	started []time.Time
}

func (g *slowGitHub) RoundTrip(req *http.Request) (*http.Response, error) {
	g.started = append(g.started, time.Now())
	if !g.answers {
		<-req.Context().Done()
		return nil, req.Context().Err()
	}
	status, body := http.StatusOK, `{"id": 3001, "name": "target", "owner": {"login": "org", "id": 1001}}`
	if strings.HasSuffix(req.URL.Path, "/access_tokens") {
		status, body = http.StatusCreated, `{"token": "ghs_late"}`
	}
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
}

// presentToken sends the same OIDC token at each call, and returns the answer
// with the time it took.
func presentToken(h *ExchangeHandler) (*httptest.ResponseRecorder, time.Duration) {
	req := authorizedExchangeRequest()
	req = req.WithContext(context.WithValue(req.Context(), TraceIDKey, "trace-deadline"))
	w := httptest.NewRecorder()
	start := time.Now()
	h.ServeHTTP(w, req)
	return w, time.Since(start)
}

// TestExchange_SlowGitHubEndsAtTheDeadline checks that a caller gets an error
// it can retry with the same OIDC token, before the server drops the
// connection. The clock is synctest's, so the real limits run in no time.
func TestExchange_SlowGitHubEndsAtTheDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("generating RSA key: %v", err)
		}
		signer, err := ghkit.NewPEMSigner(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
		if err != nil {
			t.Fatalf("NewPEMSigner: %v", err)
		}

		gh := &slowGitHub{}
		var members []github.PoolMember
		for i := range 3 {
			instance := fmt.Sprintf("test-app-%d", i+1)
			credential, err := github.NewAppCredentialSource("test-app", instance, 1, signer, "https://api.github.com")
			if err != nil {
				t.Fatalf("NewAppCredentialSource: %v", err)
			}
			client := &http.Client{Timeout: 15 * time.Second, Transport: gh} // as the server sets it
			members = append(members, github.PoolMember{Instance: instance, Provider: github.NewAppTokenProvider(credential, "https://api.github.com", client)})
		}
		al := &recordingAuditLogger{}
		h := authorizedExchangeHandler(github.NewAppPool("test-app", members, "round_robin", 0, 3, nil), &mockPolicyLoader{pol: validExchangePolicy("2001", "3001")}, al)
		h.slogger = discardSlogger()
		cache := jti.NewInMemoryCache(time.Hour)
		defer cache.Stop()
		h.jtiCache = cache

		deadline := time.Now().Add(ExchangeTimeout)
		w, took := presentToken(h)
		assertErrorCode(t, w, http.StatusBadGateway, CodeUpstream)
		if took != ExchangeTimeout {
			t.Errorf("answered after %s, want %s", took, ExchangeTimeout)
		}
		var resp ErrorResponse
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || resp.TraceID != "trace-deadline" {
			t.Errorf("trace_id = %q (%v), want trace-deadline", resp.TraceID, err)
		}
		if got := w.Header().Get("Retry-After"); got != "10" {
			t.Errorf("Retry-After = %q, want 10", got)
		}
		if got := al.lastEvent().Result; got != audit.ResultGitHubError {
			t.Errorf("audit result = %q, want %q", got, audit.ResultGitHubError)
		}
		// The third member's turn would come after the deadline.
		if len(gh.started) != 2 {
			t.Errorf("%d requests to GitHub, want 2", len(gh.started))
		}
		for _, started := range gh.started {
			if !started.Before(deadline) {
				t.Errorf("a request to GitHub started %s after the deadline", started.Sub(deadline))
			}
		}

		gh.answers = true
		if w, _ := presentToken(h); w.Code != http.StatusOK {
			t.Errorf("retry with the same token: status = %d, want 200; body = %s", w.Code, w.Body)
		}
		if got := al.lastEvent().Result; got != audit.ResultSuccess {
			t.Errorf("audit result of the retry = %q, want %q", got, audit.ResultSuccess)
		}
	})
}

// cutOffBundle denies because the deadline cut its evaluation off, as a rule
// does when it calls http.send with raise_error: false.
type cutOffBundle struct{ spyManager }

func (*cutOffBundle) Eval(ctx context.Context, _ bundle.Input) (bundle.Decision, error) {
	select {
	case <-ctx.Done():
	case <-time.After(time.Minute): // no deadline reached the rule: fail, do not hang
	}
	return bundle.Decision{Allow: false}, nil
}

// TestExchange_BundleCutOffAtTheDeadlineIsNotADenial checks that a deny from a
// rule that ran out of time does not use the OIDC token up.
func TestExchange_BundleCutOffAtTheDeadlineIsNotADenial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := authorizedExchangeHandler(targetApp(), &mockPolicyLoader{pol: validExchangePolicy("2001", "3001")}, &recordingAuditLogger{})
		h.slogger = discardSlogger()
		h.bundleManager = &cutOffBundle{spyManager{enabled: true}}
		cache := jti.NewInMemoryCache(time.Hour)
		defer cache.Stop()
		h.jtiCache = cache

		w, _ := presentToken(h)
		assertErrorCode(t, w, http.StatusServiceUnavailable, CodeBundleEvaluationFailed)

		h.bundleManager = bundle.Disabled{}
		if w, _ := presentToken(h); w.Code != http.StatusOK {
			t.Errorf("retry with the same token: status = %d, want 200; body = %s", w.Code, w.Body)
		}
	})
}
