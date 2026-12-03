package github

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/depthmark/github-sts/internal/metrics"
	"github.com/depthmark/go-ghkit"
	"github.com/golang-jwt/jwt/v5"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func generateTestKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating RSA key: %v", err)
	}
	return key
}

// testSigner returns the go-ghkit signer of key, encoded as the PEM GitHub
// generates, as a PEM-configured instance signs.
func testSigner(t *testing.T, key *rsa.PrivateKey) ghkit.Signer {
	t.Helper()
	s, err := ghkit.NewPEMSigner(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	if err != nil {
		t.Fatalf("NewPEMSigner: %v", err)
	}
	return s
}

// newTestCredential returns a credential source for apiURL that signs with
// signer.
func newTestCredential(t *testing.T, apiURL, appName, instance string, appID int64, signer ghkit.Signer) *AppCredentialSource {
	t.Helper()
	src, err := NewAppCredentialSource(appName, instance, appID, signer, apiURL)
	if err != nil {
		t.Fatalf("NewAppCredentialSource: %v", err)
	}
	return src
}

// newTestProvider returns a provider for apiURL whose credential signs with
// key in process, as a PEM-configured instance does.
func newTestProvider(t *testing.T, appName, instance string, appID int64, key *rsa.PrivateKey, apiURL string, httpClient *http.Client) *AppTokenProvider {
	t.Helper()
	return NewAppTokenProvider(newTestCredential(t, apiURL, appName, instance, appID, testSigner(t, key)), apiURL, httpClient)
}

// TestAppTokenProvider_AppRequestsCarryTheAppJWT checks that a request as
// the App carries a JWT the App's key signed, and that the provider's own
// client, which installation-token requests use, adds nothing.
func TestAppTokenProvider_AppRequestsCarryTheAppJWT(t *testing.T) {
	key := generateTestKey(t)
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	p := newTestProvider(t, "test-app", "test-instance", 12345, key, srv.URL, nil)

	for _, client := range []*http.Client{p.appClient, p.httpClient} {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/app", nil)
		if err != nil {
			t.Fatalf("building the request: %v", err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("GET /app: %v", err)
		}
		_ = resp.Body.Close()
	}

	if len(seen) != 2 || seen[1] != "" {
		t.Fatalf("Authorization headers = %q, want the App JWT, then none", seen)
	}
	token, ok := strings.CutPrefix(seen[0], "Bearer ")
	if !ok {
		t.Fatalf("Authorization = %q, want a bearer credential", seen[0])
	}
	parsed, err := jwt.Parse(token, func(*jwt.Token) (any, error) { return &key.PublicKey, nil }, jwt.WithValidMethods([]string{"RS256"}))
	if err != nil {
		t.Fatalf("the App JWT does not verify against the App's key: %v", err)
	}
	if iss, _ := parsed.Claims.GetIssuer(); iss != "12345" {
		t.Errorf("iss = %q, want 12345", iss)
	}
}

func TestAppTokenProvider_GetInstallationID_OrgOnly(t *testing.T) {
	key := generateTestKey(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Should always use /orgs/{org}/installation.
		if !strings.Contains(r.URL.Path, "/orgs/") {
			t.Errorf("expected org endpoint, got %s", r.URL.Path)
		}
		if strings.Contains(r.URL.Path, "/repos/") {
			t.Errorf("should not call repo endpoint, got %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]int64{"id": 42})
	}))
	defer srv.Close()

	p := newTestProvider(t, "test-app", "test-instance", 12345, key, srv.URL, nil)

	// Repo-level scope should still use org endpoint.
	id, err := p.GetInstallationID(context.Background(), "myorg/myrepo")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if id != 42 {
		t.Fatalf("expected 42, got %d", id)
	}
}

func TestAppTokenProvider_GetInstallationID_Caching(t *testing.T) {
	key := generateTestKey(t)
	callCount := 0

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]int64{"id": 42})
	}))
	defer srv.Close()

	p := newTestProvider(t, "test-app", "test-instance", 12345, key, srv.URL, nil)

	_, _ = p.GetInstallationID(context.Background(), "myorg")
	_, _ = p.GetInstallationID(context.Background(), "myorg")

	if callCount != 1 {
		t.Fatalf("expected 1 API call (cached), got %d", callCount)
	}
}

func TestAppTokenProvider_GetInstallationToken_WithPermissions(t *testing.T) {
	key := generateTestKey(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/installation"):
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]int64{"id": 42})

		case strings.Contains(r.URL.Path, "/access_tokens"):
			// Verify the request body contains permissions.
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)

			perms, ok := body["permissions"].(map[string]any)
			if !ok {
				t.Error("expected permissions in body")
			}
			if perms["contents"] != "read" {
				t.Errorf("expected contents:read, got %v", perms["contents"])
			}

			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "ghs_scoped"})
		}
	}))
	defer srv.Close()

	p := newTestProvider(t, "test-app", "test-instance", 12345, key, srv.URL, nil)

	token, err := p.GetInstallationToken(context.Background(), "myorg",
		map[string]string{"contents": "read"}, nil, "test")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if token != "ghs_scoped" {
		t.Fatalf("unexpected token: %s", token)
	}
}

func TestAppTokenProvider_GetInstallationToken_RepoRestriction(t *testing.T) {
	key := generateTestKey(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/installation"):
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]int64{"id": 42})

		case strings.Contains(r.URL.Path, "/access_tokens"):
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)

			repos, ok := body["repositories"].([]any)
			if !ok {
				t.Error("expected repositories in body for repo-level scope")
			}
			if len(repos) != 1 || repos[0] != "myrepo" {
				t.Errorf("expected [myrepo], got %v", repos)
			}

			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "ghs_repo"})
		}
	}))
	defer srv.Close()

	p := newTestProvider(t, "test-app", "test-instance", 12345, key, srv.URL, nil)

	token, err := p.GetInstallationToken(context.Background(), "myorg/myrepo",
		map[string]string{"contents": "read"}, nil, "test")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if token != "ghs_repo" {
		t.Fatalf("unexpected token: %s", token)
	}
}

func TestAppTokenProvider_GetInstallationToken_RejectsEmptyRepositoryList(t *testing.T) {
	p := newTestProvider(t, "test-app", "test-app", 12345, generateTestKey(t), "https://api.invalid", nil)

	_, err := p.GetInstallationToken(context.Background(), "myorg", map[string]string{"contents": "read"}, []string{}, "test")
	if err == nil || !strings.Contains(err.Error(), "empty repository list") {
		t.Fatalf("expected empty repository list error, got: %v", err)
	}
}

func TestExtractRateLimitHeaders(t *testing.T) {
	resp := &http.Response{
		StatusCode: http.StatusOK,
		Header: http.Header{
			"X-Ratelimit-Limit":     {"5000"},
			"X-Ratelimit-Remaining": {"4999"},
			"X-Ratelimit-Used":      {"1"},
			"X-Ratelimit-Reset":     {"1711900000"},
			"X-Ratelimit-Resource":  {"core"},
		},
	}

	info := ExtractRateLimitHeaders(resp, "test-app-extract", "test-instance", "test")
	if !info.Complete || info.Limit != 5000 || info.Remaining != 4999 || info.Used != 1 || info.ResetAt.Unix() != 1711900000 {
		t.Errorf("ExtractRateLimitHeaders() = %+v", info)
	}
	// Parsing alone never writes the gauges: only the QuotaStore renders
	// them, from responses known to describe an installation bucket.
	if n := testutil.CollectAndCount(metrics.GitHubRateLimitRemaining.WithLabelValues("test-app-extract", "test-instance", "core")); n != 1 {
		t.Fatalf("collect count = %d", n)
	}
	if got := testutil.ToFloat64(metrics.GitHubRateLimitRemaining.WithLabelValues("test-app-extract", "test-instance", "core")); got != 0 {
		t.Errorf("remaining gauge = %v, want untouched (0)", got)
	}
}

func TestExtractRateLimitHeaders_PrimaryExceeded(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusTooManyRequests} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			app := "rl-primary-" + http.StatusText(status)
			resp := &http.Response{
				StatusCode: status,
				Header: http.Header{
					"X-Ratelimit-Remaining": {"0"},
					"X-Ratelimit-Limit":     {"5000"},
					"X-Ratelimit-Resource":  {"core"},
				},
			}

			ExtractRateLimitHeaders(resp, app, "test-instance", "test")

			if got := testutil.ToFloat64(metrics.GitHubRateLimitExceededTotal.WithLabelValues(app, "test-instance", "core", "test")); got != 1 {
				t.Errorf("GitHubRateLimitExceededTotal = %v, want 1", got)
			}
			if got := testutil.ToFloat64(metrics.GitHubSecondaryRateLimitTotal.WithLabelValues(app, "test-instance", "test")); got != 0 {
				t.Errorf("GitHubSecondaryRateLimitTotal = %v, want 0 (this is a primary limit, not secondary)", got)
			}
		})
	}
}

func TestExtractRateLimitHeaders_SecondaryLimit(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusTooManyRequests} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			app := "rl-secondary-" + http.StatusText(status)
			resp := &http.Response{
				StatusCode: status,
				Header: http.Header{
					"Retry-After": {"60"},
				},
			}

			ExtractRateLimitHeaders(resp, app, "test-instance", "test")

			if got := testutil.ToFloat64(metrics.GitHubSecondaryRateLimitTotal.WithLabelValues(app, "test-instance", "test")); got != 1 {
				t.Errorf("GitHubSecondaryRateLimitTotal = %v, want 1", got)
			}
			if got := testutil.ToFloat64(metrics.GitHubSecondaryRateLimitRetryAfter.WithLabelValues(app, "test-instance")); got != 60 {
				t.Errorf("GitHubSecondaryRateLimitRetryAfter = %v, want 60", got)
			}
			if got := testutil.ToFloat64(metrics.GitHubRateLimitExceededTotal.WithLabelValues(app, "test-instance", "core", "test")); got != 0 {
				t.Errorf("GitHubRateLimitExceededTotal = %v, want 0 (this is a secondary limit, not primary)", got)
			}
		})
	}
}

// TestExtractRateLimitHeaders_NoSignal_DoesNotCountAsExceeded guards a
// regression where the primary-limit check compared a parsed float that
// defaults to 0 when X-RateLimit-Remaining is absent — indistinguishable
// from the header actually being "0" — so any bare 403/429 (a permissions
// error, a WAF block, anything with no rate-limit headers at all) was
// misclassified and counted as a rate limit event.
func TestExtractRateLimitHeaders_NoSignal_DoesNotCountAsExceeded(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusTooManyRequests} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			app := "rl-nosignal-" + http.StatusText(status)
			resp := &http.Response{StatusCode: status, Header: http.Header{}}

			ExtractRateLimitHeaders(resp, app, "test-instance", "test")

			if got := testutil.ToFloat64(metrics.GitHubRateLimitExceededTotal.WithLabelValues(app, "test-instance", "core", "test")); got != 0 {
				t.Errorf("GitHubRateLimitExceededTotal = %v, want 0 (no signal present, must not be counted as a rate limit event)", got)
			}
			if got := testutil.ToFloat64(metrics.GitHubSecondaryRateLimitTotal.WithLabelValues(app, "test-instance", "test")); got != 0 {
				t.Errorf("GitHubSecondaryRateLimitTotal = %v, want 0", got)
			}
		})
	}
}

func TestDiffPermissions(t *testing.T) {
	tests := []struct {
		name      string
		requested map[string]string
		granted   map[string]string
		want      map[string]string // permission → status
	}{
		{
			name:      "all ok",
			requested: map[string]string{"contents": "read"},
			granted:   map[string]string{"contents": "read", "metadata": "read"},
			want:      map[string]string{"contents": "ok"},
		},
		{
			name:      "granted exceeds requested",
			requested: map[string]string{"contents": "read"},
			granted:   map[string]string{"contents": "write"},
			want:      map[string]string{"contents": "ok"},
		},
		{
			name:      "insufficient",
			requested: map[string]string{"contents": "write"},
			granted:   map[string]string{"contents": "read"},
			want:      map[string]string{"contents": "insufficient"},
		},
		{
			name:      "missing",
			requested: map[string]string{"administration": "write"},
			granted:   map[string]string{"contents": "read"},
			want:      map[string]string{"administration": "missing"},
		},
		{
			name:      "mixed",
			requested: map[string]string{"contents": "write", "metadata": "read", "issues": "write"},
			granted:   map[string]string{"contents": "read", "metadata": "read"},
			want:      map[string]string{"contents": "insufficient", "issues": "missing", "metadata": "ok"},
		},
		{
			name:      "granted nil → unknown",
			requested: map[string]string{"contents": "read"},
			granted:   nil,
			want:      map[string]string{"contents": "unknown"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			diff := DiffPermissions(tt.requested, tt.granted)
			if len(diff) != len(tt.want) {
				t.Fatalf("len(diff) = %d, want %d (%v)", len(diff), len(tt.want), diff)
			}
			for _, e := range diff {
				if got := e.Status; got != tt.want[e.Permission] {
					t.Errorf("%s status = %q, want %q", e.Permission, got, tt.want[e.Permission])
				}
			}
			// Verify deterministic alphabetical ordering.
			for i := 1; i < len(diff); i++ {
				if diff[i-1].Permission > diff[i].Permission {
					t.Errorf("diff not sorted: %s before %s", diff[i-1].Permission, diff[i].Permission)
				}
			}
		})
	}
}

func TestAppTokenProvider_GetInstallationToken_422CapturesDiff(t *testing.T) {
	key := generateTestKey(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/installation"):
			// Installation has only contents:read.
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": 42,
				"permissions": map[string]string{
					"contents": "read",
					"metadata": "read",
				},
			})

		case strings.Contains(r.URL.Path, "/access_tokens"):
			// Reject — caller asked for administration:write which isn't granted.
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"message":"The permissions requested are not granted to this installation."}`))
		}
	}))
	defer srv.Close()

	p := newTestProvider(t, "test-app", "test-instance", 12345, key, srv.URL, nil)

	_, err := p.GetInstallationToken(context.Background(), "myorg/myrepo",
		map[string]string{"administration": "write", "contents": "write"}, nil, "test")
	if err == nil {
		t.Fatal("expected error from 422")
	}
	if !strings.Contains(err.Error(), "HTTP 422") {
		t.Fatalf("unexpected error: %v", err)
	}

	// Granted permissions should now be cached and queryable for diff.
	granted := p.GetGrantedPermissions("myorg/myrepo")
	if granted == nil {
		t.Fatal("expected cached granted permissions, got nil")
	}
	if granted["contents"] != "read" || granted["metadata"] != "read" {
		t.Errorf("unexpected granted perms: %v", granted)
	}
	if _, found := granted["administration"]; found {
		t.Errorf("administration should not be in granted perms: %v", granted)
	}

	// And the diff should classify the failure correctly.
	diff := DiffPermissions(map[string]string{"administration": "write", "contents": "write"}, granted)
	if len(diff) != 2 {
		t.Fatalf("expected 2 diff entries, got %d", len(diff))
	}
	statuses := map[string]string{}
	for _, e := range diff {
		statuses[e.Permission] = e.Status
	}
	if statuses["administration"] != "missing" {
		t.Errorf("administration status = %q, want missing", statuses["administration"])
	}
	if statuses["contents"] != "insufficient" {
		t.Errorf("contents status = %q, want insufficient", statuses["contents"])
	}
}

func TestAppTokenProvider_GetInstallationToken_RepositoryNotAccessible(t *testing.T) {
	const settingsURL = "https://github.com/organizations/myorg/settings/installations/42"
	tests := []struct {
		name          string
		selection     string
		htmlURL       string
		wantInMessage []string
	}{
		{
			name:          "selected repositories",
			selection:     "selected",
			htmlURL:       settingsURL,
			wantInMessage: []string{"limited to selected repositories", "add it to the installation's repository access at " + settingsURL},
		},
		{
			name:          "all repositories",
			selection:     "all",
			htmlURL:       settingsURL,
			wantInMessage: []string{"can access all repositories", "most likely does not exist"},
		},
		{
			name:          "selection not reported",
			wantInMessage: []string{"does not exist or is not among the repositories of installation 42"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/installation"):
					w.WriteHeader(http.StatusOK)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"id":                   42,
						"permissions":          map[string]string{"contents": "read", "metadata": "read"},
						"repository_selection": tt.selection,
						"html_url":             tt.htmlURL,
					})
				case strings.Contains(r.URL.Path, "/access_tokens"):
					w.WriteHeader(http.StatusUnprocessableEntity)
					_, _ = w.Write([]byte(`{"message":"There is at least one repository that does not exist or is not accessible to the parent installation.","status":"422"}`))
				}
			}))
			defer srv.Close()

			p := newTestProvider(t, "test-app", "test-instance", 12345, generateTestKey(t), srv.URL, nil)
			_, err := p.GetInstallationToken(context.Background(), "myorg/newrepo", map[string]string{"contents": "read"}, nil, "test")

			var mintErr *TokenMintError
			if !errors.As(err, &mintErr) {
				t.Fatalf("expected *TokenMintError, got %T: %v", err, err)
			}
			if mintErr.Retryable || mintErr.StatusCode != http.StatusUnprocessableEntity {
				t.Errorf("TokenMintError = {StatusCode: %d, Retryable: %v}, want {422, false}", mintErr.StatusCode, mintErr.Retryable)
			}
			var accessErr *RepositoryAccessError
			if !errors.As(err, &accessErr) {
				t.Fatalf("expected *RepositoryAccessError, got: %v", err)
			}
			if accessErr.Repository != "myorg/newrepo" || accessErr.InstallationID != 42 || accessErr.RepositorySelection != tt.selection {
				t.Errorf("RepositoryAccessError = %+v", accessErr)
			}
			msg := err.Error()
			for _, want := range append([]string{`instance "test-instance"`, "(app_id: 12345)", `cannot access repository "myorg/newrepo"`}, tt.wantInMessage...) {
				if !strings.Contains(msg, want) {
					t.Errorf("error does not contain %q:\n%s", want, msg)
				}
			}
			if strings.Contains(msg, "permissions") {
				t.Errorf("error points at permissions for a repository-access refusal:\n%s", msg)
			}
		})
	}
}

func TestExtractOrg(t *testing.T) {
	tests := []struct {
		scope string
		want  string
	}{
		{"myorg", "myorg"},
		{"myorg/myrepo", "myorg"},
		{"myorg/sub/path", "myorg"},
	}

	for _, tt := range tests {
		got := extractOrg(tt.scope)
		if got != tt.want {
			t.Errorf("extractOrg(%q) = %q, want %q", tt.scope, got, tt.want)
		}
	}
}

// --- TokenMintError retryability classification (design doc §5.2.1) ---
//
// This table is the contract AppPool's failover logic depends on, so it's
// tested directly against GetInstallationToken/GetInstallationID rather
// than only indirectly through pool-level behavior (see app_pool_test.go).

func TestGetInstallationToken_RetryabilityClassification(t *testing.T) {
	tests := []struct {
		name          string
		handler       http.HandlerFunc
		closeServer   bool // simulate a network/transport error
		wantRetryable bool
		wantStatus    int // 0 = don't check (transport error has no status)
	}{
		{
			name:          "403 primary rate limit exceeded",
			handler:       statusHandler(http.StatusForbidden, map[string]string{"X-RateLimit-Remaining": "0"}),
			wantRetryable: true,
			wantStatus:    http.StatusForbidden,
		},
		{
			name:          "403 secondary/abuse rate limit",
			handler:       statusHandler(http.StatusForbidden, map[string]string{"Retry-After": "30"}),
			wantRetryable: true,
			wantStatus:    http.StatusForbidden,
		},
		{
			name:          "bare 403 with neither rate-limit signal",
			handler:       statusHandler(http.StatusForbidden, nil),
			wantRetryable: false,
			wantStatus:    http.StatusForbidden,
		},
		{
			name:          "5xx",
			handler:       statusHandler(http.StatusServiceUnavailable, nil),
			wantRetryable: true,
			wantStatus:    http.StatusServiceUnavailable,
		},
		{
			name:          "422 permission mismatch",
			handler:       statusHandler(http.StatusUnprocessableEntity, nil),
			wantRetryable: false,
			wantStatus:    http.StatusUnprocessableEntity,
		},
		{
			name:          "unrecognized future status",
			handler:       statusHandler(http.StatusTeapot, nil),
			wantRetryable: false,
			wantStatus:    http.StatusTeapot,
		},
		{
			name:          "network/transport error",
			closeServer:   true,
			wantRetryable: true,
			wantStatus:    0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := tt.handler
			if handler == nil {
				handler = succeedHandler("unused")
			}
			srv := newMockGitHubServer(42, handler)
			apiURL := srv.URL
			if tt.closeServer {
				srv.Close()
			} else {
				defer srv.Close()
			}

			key := generateTestKey(t)
			p := newTestProvider(t, "test-app", "test-instance", 12345, key, apiURL, nil)
			_, err := p.GetInstallationToken(context.Background(), "myorg/myrepo", map[string]string{"contents": "read"}, nil, "test")
			if err == nil {
				t.Fatal("expected an error")
			}
			var mintErr *TokenMintError
			if !errors.As(err, &mintErr) {
				t.Fatalf("expected *TokenMintError, got %T: %v", err, err)
			}
			if mintErr.Retryable != tt.wantRetryable {
				t.Errorf("Retryable = %v, want %v", mintErr.Retryable, tt.wantRetryable)
			}
			if tt.wantStatus != 0 && mintErr.StatusCode != tt.wantStatus {
				t.Errorf("StatusCode = %d, want %d", mintErr.StatusCode, tt.wantStatus)
			}
		})
	}
}

func TestRetryAfter(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	tests := []struct {
		name    string
		status  int
		headers map[string]string
		want    time.Duration
	}{
		{"5xx", http.StatusBadGateway, nil, upstreamRetryAfter},
		{"secondary limit names its wait", http.StatusForbidden, map[string]string{"Retry-After": "30"}, 30 * time.Second},
		{"primary limit waits for the reset", http.StatusTooManyRequests,
			map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1700000090"}, 90 * time.Second},
		{"primary limit without a reset", http.StatusForbidden, map[string]string{"X-RateLimit-Remaining": "0"}, rateLimitRetryAfter},
		{"reset already passed", http.StatusForbidden,
			map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1699999000"}, time.Second},
		{"wait capped", http.StatusForbidden, map[string]string{"Retry-After": "86400"}, maxRetryAfter},
		{"bare 403 is not a rate limit", http.StatusForbidden, nil, 0},
		{"422 cannot be waited out", http.StatusUnprocessableEntity, nil, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: tt.status, Header: http.Header{}}
			for k, v := range tt.headers {
				resp.Header.Set(k, v)
			}
			if got := retryAfter(resp, now); got != tt.want {
				t.Errorf("retryAfter = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAppTokenProvider_GetInstallationToken_RateLimitCarriesRetryAfter(t *testing.T) {
	srv := newMockGitHubServer(42, statusHandler(http.StatusForbidden, map[string]string{"Retry-After": "45"}))
	defer srv.Close()

	p := newTestProvider(t, "test-app", "test-instance", 12345, generateTestKey(t), srv.URL, nil)
	_, err := p.GetInstallationToken(context.Background(), "myorg/myrepo", map[string]string{"contents": "read"}, nil, "test")
	var mintErr *TokenMintError
	if !errors.As(err, &mintErr) {
		t.Fatalf("expected *TokenMintError, got %T: %v", err, err)
	}
	if mintErr.RetryAfter != 45*time.Second {
		t.Errorf("RetryAfter = %v, want 45s", mintErr.RetryAfter)
	}
}

func TestFetchInstallationID_RateLimitIsNotAnAuthFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	p := newTestProvider(t, "test-app", "test-instance", 12345, generateTestKey(t), srv.URL, nil)
	_, err := p.GetInstallationID(context.Background(), "myorg")
	var mintErr *TokenMintError
	if !errors.As(err, &mintErr) {
		t.Fatalf("expected *TokenMintError, got %T: %v", err, err)
	}
	if mintErr.RetryAfter != rateLimitRetryAfter {
		t.Errorf("RetryAfter = %v, want %v", mintErr.RetryAfter, rateLimitRetryAfter)
	}
	if strings.Contains(err.Error(), "authentication failed") {
		t.Errorf("a rate limit is reported as an authentication failure: %v", err)
	}
}

func TestFetchInstallationID_FailuresAreRetryable(t *testing.T) {
	// Every fetchInstallationID failure is a property of this specific
	// instance's credentials/installation — another pool member's
	// independent credentials may well succeed where this one didn't (see
	// design doc §5.6). Unlike GetInstallationToken's 422, there is no
	// "retrying elsewhere can't help" case here.
	tests := []struct {
		name   string
		status int
	}{
		{"not installed", http.StatusNotFound},
		{"auth failed", http.StatusUnauthorized},
		{"forbidden", http.StatusForbidden},
		{"server error", http.StatusInternalServerError},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.status)
			}))
			defer srv.Close()

			key := generateTestKey(t)
			p := newTestProvider(t, "test-app", "test-instance", 12345, key, srv.URL, nil)
			_, err := p.GetInstallationID(context.Background(), "myorg")
			if err == nil {
				t.Fatal("expected an error")
			}
			var mintErr *TokenMintError
			if !errors.As(err, &mintErr) {
				t.Fatalf("expected *TokenMintError, got %T: %v", err, err)
			}
			if !mintErr.Retryable {
				t.Errorf("Retryable = false for HTTP %d, want true", tt.status)
			}
		})
	}
}

func TestFetchInstallationID_TransportErrorIsRetryable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.Close() // already closed — every request is a transport error

	key := generateTestKey(t)
	p := newTestProvider(t, "test-app", "test-instance", 12345, key, srv.URL, nil)
	_, err := p.GetInstallationID(context.Background(), "myorg")
	if err == nil {
		t.Fatal("expected an error")
	}
	var mintErr *TokenMintError
	if !errors.As(err, &mintErr) {
		t.Fatalf("expected *TokenMintError, got %T: %v", err, err)
	}
	if !mintErr.Retryable {
		t.Error("expected Retryable = true for a transport error")
	}
}
