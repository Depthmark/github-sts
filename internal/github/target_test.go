package github

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestParseRepositoryScope(t *testing.T) {
	scope, err := ParseRepositoryScope("Depthmark/github-sts")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if scope.Owner != "Depthmark" || scope.Repository != "github-sts" {
		t.Fatalf("unexpected scope: %+v", scope)
	}
}

func TestParseRepositoryScope_RejectsOrganizationScope(t *testing.T) {
	_, err := ParseRepositoryScope("Depthmark")
	if !errors.Is(err, ErrOrganizationScopeUnsupported) {
		t.Fatalf("error = %v, want ErrOrganizationScopeUnsupported", err)
	}
}

func TestParseRepositoryScope_RejectsMalformed(t *testing.T) {
	for _, scope := range []string{
		"", "/", "/repo", "org/", "org//repo", "org/repo/extra",
		".", "..", "org/.", "org/..", "org--name/repo", "org/repo name",
	} {
		t.Run(scope, func(t *testing.T) {
			if _, err := ParseRepositoryScope(scope); err == nil {
				t.Fatalf("expected %q to fail", scope)
			}
		})
	}
}

func TestAppTokenProvider_ResolveTarget(t *testing.T) {
	key := generateTestKey(t)
	requestCounts := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/installation"):
			requestCounts["installation"]++
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]int64{"id": 42})
		case strings.Contains(r.URL.Path, "/access_tokens"):
			requestCounts["token"]++
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if repositories, ok := body["repositories"].([]any); !ok || len(repositories) != 1 || repositories[0] != "github-sts" {
				t.Errorf("target-resolution repositories = %v", body["repositories"])
			}
			permissions, _ := body["permissions"].(map[string]any)
			if permissions["metadata"] != "read" {
				t.Errorf("target-resolution permissions = %v", permissions)
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "ghs_lookup"})
		case r.URL.Path == "/repos/Depthmark/github-sts":
			requestCounts["repository"]++
			if r.Header.Get("Authorization") != "Bearer ghs_lookup" {
				t.Errorf("unexpected repository authorization header")
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": 1198676434, "name": "github-sts", "full_name": "Depthmark/github-sts",
				"owner": map[string]any{"id": 268749784, "login": "Depthmark"},
			})
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	p := newTestProvider(t, "test-app", "test-app", 12345, key, srv.URL, nil)
	scope := RepositoryScope{Owner: "Depthmark", Repository: "github-sts"}
	for range 2 {
		identity, err := p.ResolveTarget(context.Background(), scope)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if identity.Scope != "Depthmark/github-sts" || identity.OwnerID != "268749784" || identity.RepositoryID != "1198676434" {
			t.Fatalf("unexpected identity: %+v", identity)
		}
	}
	if requestCounts["installation"] != 1 || requestCounts["token"] != 1 || requestCounts["repository"] != 1 {
		t.Fatalf("expected one resolution sequence, got %v", requestCounts)
	}
}

// TestAppTokenProvider_ResolveTarget_RecordsOnlyInstallationBucket checks
// which responses reach the QuotaStore. The repository read is made with an
// installation token and describes that installation's bucket. The two App
// JWT calls before it (installation lookup, token mint) spend a different
// bucket, so their headers are deliberately more recent and lower here: if
// either were recorded, it would win.
func TestAppTokenProvider_ResolveTarget_RecordsOnlyInstallationBucket(t *testing.T) {
	const app = "target-quota"
	installationReset := time.Now().Add(30 * time.Minute).Unix()
	jwtHeaders := func(w http.ResponseWriter) {
		w.Header().Set("X-RateLimit-Limit", "15000")
		w.Header().Set("X-RateLimit-Remaining", "3")
		w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(installationReset+600, 10))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/installation"):
			jwtHeaders(w)
			_ = json.NewEncoder(w).Encode(map[string]int64{"id": 42})
		case strings.Contains(r.URL.Path, "/access_tokens"):
			jwtHeaders(w)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "ghs_lookup"})
		case r.URL.Path == "/repos/Depthmark/github-sts":
			w.Header().Set("X-RateLimit-Limit", "5000")
			w.Header().Set("X-RateLimit-Remaining", "4321")
			w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(installationReset, 10))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": 1198676434, "name": "github-sts", "full_name": "Depthmark/github-sts",
				"owner": map[string]any{"id": 268749784, "login": "Depthmark"},
			})
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	quota := NewQuotaStore()
	p := newTestProvider(t, app, "i1", 12345, generateTestKey(t), srv.URL, nil)
	p.SetQuotaStore(quota)
	if _, err := p.ResolveTarget(context.Background(), RepositoryScope{Owner: "Depthmark", Repository: "github-sts"}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	q, ok := quota.Lowest(app, "i1", "core")
	if !ok {
		t.Fatal("installation-token response was not recorded")
	}
	if q.Remaining != 4321 || q.Limit != 5000 || q.Account != "depthmark" {
		t.Errorf("recorded quota = %+v; want the repository read (4321 of 5000, account depthmark), not an App JWT response", q)
	}
}

// TestAppTokenProvider_RateLimitedMintRequestsProbe checks that a rate-limit
// signal on an App JWT call asks the poller to refresh the instance, without
// recording that call's headers as installation quota.
func TestAppTokenProvider_RateLimitedMintRequestsProbe(t *testing.T) {
	const app = "mint-probe"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/installation"):
			_ = json.NewEncoder(w).Encode(map[string]int64{"id": 42})
		case strings.Contains(r.URL.Path, "/access_tokens"):
			w.Header().Set("X-RateLimit-Limit", "5000")
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10))
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	quota := NewQuotaStore()
	p := newTestProvider(t, app, "i1", 12345, generateTestKey(t), srv.URL, nil)
	p.SetQuotaStore(quota)
	if _, err := p.GetInstallationToken(context.Background(), "Depthmark/github-sts", map[string]string{"contents": "read"}, nil, "policy_loader"); err == nil {
		t.Fatal("expected the rate-limited mint to fail")
	}

	select {
	case key := <-quota.probeRequests():
		if key != (poolInstanceKey{logicalApp: app, instance: "i1"}) {
			t.Errorf("probe requested for %+v", key)
		}
	default:
		t.Error("rate-limited mint did not request a probe")
	}
	if _, ok := quota.Lowest(app, "i1", "core"); ok {
		t.Error("App JWT response headers were recorded as installation quota")
	}
}

func TestAppTokenProvider_ResolveTarget_RejectsNonCanonicalScope(t *testing.T) {
	srv := targetTestServer(t, "Depthmark", "github-sts", 268749784, 1198676434, nil)
	defer srv.Close()
	p := newTestProvider(t, "test-app", "test-app", 12345, generateTestKey(t), srv.URL, nil)

	_, err := p.ResolveTarget(context.Background(), RepositoryScope{Owner: "depthmark", Repository: "github-sts"})
	if err == nil || !strings.Contains(err.Error(), "not canonical") {
		t.Fatalf("expected non-canonical scope error, got %v", err)
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestAppTokenProvider_ResolveTarget_SharedLookupJudgesEachSpelling holds the
// lookup a misspelled scope started until a correct caller waits on it too.
func TestAppTokenProvider_ResolveTarget_SharedLookupJudgesEachSpelling(t *testing.T) {
	srv := targetTestServer(t, "Depthmark", "github-sts", 268749784, 1198676434, nil)
	defer srv.Close()

	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		lookups := 0
		client := &http.Client{Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			if strings.HasPrefix(r.URL.Path, "/repos/") && !strings.HasSuffix(r.URL.Path, "/installation") {
				lookups++
				<-release
			}
			w := httptest.NewRecorder()
			srv.Config.Handler.ServeHTTP(w, r)
			return w.Result(), nil
		})}
		p := newTestProvider(t, "test-app", "test-app", 12345, generateTestKey(t), testAPIURL, client)

		var misspelledErr, correctErr error
		var identity TargetIdentity
		go func() {
			_, misspelledErr = p.ResolveTarget(t.Context(), RepositoryScope{Owner: "depthmark", Repository: "github-sts"})
		}()
		synctest.Wait()
		go func() {
			identity, correctErr = p.ResolveTarget(t.Context(), RepositoryScope{Owner: "Depthmark", Repository: "github-sts"})
		}()
		synctest.Wait()
		close(release)
		synctest.Wait()

		if !errors.Is(misspelledErr, ErrTargetScopeNotCanonical) {
			t.Errorf("misspelled caller: got error %v, want ErrTargetScopeNotCanonical", misspelledErr)
		}
		if correctErr != nil || identity.RepositoryID != "1198676434" {
			t.Errorf("correct caller: got %+v, error %v, want repository 1198676434", identity, correctErr)
		}
		if lookups != 1 {
			t.Errorf("got %d repository lookups, want 1 shared by both callers", lookups)
		}
	})
}

func TestAppTokenProvider_ResolveTarget_RejectsInvalidIdentity(t *testing.T) {
	srv := targetTestServer(t, "Depthmark", "github-sts", 0, 1198676434, nil)
	defer srv.Close()
	p := newTestProvider(t, "test-app", "test-app", 12345, generateTestKey(t), srv.URL, nil)

	_, err := p.ResolveTarget(context.Background(), RepositoryScope{Owner: "Depthmark", Repository: "github-sts"})
	if err == nil || !strings.Contains(err.Error(), "invalid immutable identity") {
		t.Fatalf("expected invalid identity error, got %v", err)
	}
}

func TestAppTokenProvider_GetInstallationTokenForTarget_UsesRepositoryID(t *testing.T) {
	var repositoryIDs []any
	srv := targetTestServer(t, "Depthmark", "github-sts", 268749784, 1198676434, func(body map[string]any) {
		repositoryIDs, _ = body["repository_ids"].([]any)
		if _, ok := body["repositories"]; ok {
			t.Error("repository names must not be sent for final target mint")
		}
	})
	defer srv.Close()
	p := newTestProvider(t, "test-app", "test-app", 12345, generateTestKey(t), srv.URL, nil)

	minted, _, err := p.GetInstallationTokenForTarget(context.Background(), TargetIdentity{
		Scope: "Depthmark/github-sts", RepositoryID: "1198676434",
	}, UnnarrowedPermissions(map[string]string{"contents": "read"}), "test")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if minted.Token != "ghs_test" {
		t.Fatalf("token = %q", minted.Token)
	}
	if len(repositoryIDs) != 1 || repositoryIDs[0] != float64(1198676434) {
		t.Fatalf("repository_ids = %v", repositoryIDs)
	}
}

func targetTestServer(t *testing.T, owner, repository string, ownerID, repositoryID int64, inspectToken func(map[string]any)) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/installation"):
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]int64{"id": 42})
		case strings.Contains(r.URL.Path, "/access_tokens"):
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if inspectToken != nil {
				inspectToken(body)
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "ghs_test"})
		case strings.HasPrefix(r.URL.Path, "/repos/"):
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": repositoryID, "name": repository, "full_name": owner + "/" + repository,
				"owner": map[string]any{"id": ownerID, "login": owner},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

// GitHub's expires_at is the only source of truth for a token's lifetime;
// the broker must carry it through rather than assume the one-hour default.
func TestAppTokenProvider_GetInstallationTokenForTarget_ParsesExpiry(t *testing.T) {
	want := time.Now().Add(42 * time.Minute).UTC().Truncate(time.Second)
	srv := targetTestServerWithExpiry(t, want.Format(time.RFC3339))
	defer srv.Close()
	p := newTestProvider(t, "test-app", "test-app", 12345, generateTestKey(t), srv.URL, nil)

	token, _, err := p.GetInstallationTokenForTarget(context.Background(), TargetIdentity{
		Scope: "Depthmark/github-sts", RepositoryID: "1198676434",
	}, UnnarrowedPermissions(map[string]string{"contents": "read"}), "test")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !token.ExpiresAt.Equal(want) {
		t.Fatalf("ExpiresAt = %v, want %v", token.ExpiresAt, want)
	}
}

// A missing or malformed expires_at must not cost the caller a token it can
// still use — the lifetime degrades to unknown, the mint still succeeds.
func TestAppTokenProvider_GetInstallationTokenForTarget_UnusableExpiry(t *testing.T) {
	for name, raw := range map[string]string{
		"absent":      "",
		"unparseable": "not-a-timestamp",
	} {
		t.Run(name, func(t *testing.T) {
			srv := targetTestServerWithExpiry(t, raw)
			defer srv.Close()
			p := newTestProvider(t, "test-app", "test-app", 12345, generateTestKey(t), srv.URL, nil)

			token, _, err := p.GetInstallationTokenForTarget(context.Background(), TargetIdentity{
				Scope: "Depthmark/github-sts", RepositoryID: "1198676434",
			}, UnnarrowedPermissions(map[string]string{"contents": "read"}), "test")
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if token.Token != "ghs_test" {
				t.Fatalf("token = %q, want the mint to still succeed", token.Token)
			}
			if !token.ExpiresAt.IsZero() {
				t.Fatalf("ExpiresAt = %v, want the zero time", token.ExpiresAt)
			}
		})
	}
}

// targetTestServerWithExpiry mints a token carrying the given raw expires_at
// value; an empty string omits the field entirely.
func targetTestServerWithExpiry(t *testing.T, expiresAt string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/installation"):
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]int64{"id": 42})
		case strings.Contains(r.URL.Path, "/access_tokens"):
			body := map[string]string{"token": "ghs_test"}
			if expiresAt != "" {
				body["expires_at"] = expiresAt
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(body)
		default:
			t.Errorf("unexpected request path %q", r.URL.Path)
		}
	}))
}
