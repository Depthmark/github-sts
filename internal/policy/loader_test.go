package policy

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

// mockTokenProvider implements TokenProvider for tests.
type mockTokenProvider struct {
	token  string
	err    error
	scopes []string // captures the scope passed to each call, in order
}

func loadRequest(scope, appName, identity string) LoadRequest {
	request := LoadRequest{Scope: scope, AppName: appName, Identity: identity}
	if strings.Contains(scope, "/") {
		request.TargetOwnerID = "1001"
		request.TargetRepositoryID = "2001"
	}
	return request
}

func (m *mockTokenProvider) GetInstallationToken(_ context.Context, scope string, _ map[string]string, _ []string, _ string) (string, string, error) {
	m.scopes = append(m.scopes, scope)
	return m.token, "", m.err
}

// testLoader creates a loader with a single app "default" for convenience.
// The default resolution mode is org_first when an org policy repo is set;
// pass mode="" to take that default, or override with an explicit mode.
func testLoader(tp TokenProvider, apiURL, orgPolicyRepo string, cacheTTL time.Duration) *GitHubPolicyLoader {
	return testLoaderWithMode(tp, apiURL, orgPolicyRepo, "", cacheTTL)
}

func testLoaderWithMode(tp TokenProvider, apiURL, orgPolicyRepo string, mode Resolution, cacheTTL time.Duration) *GitHubPolicyLoader {
	tps := map[string]TokenProvider{"default": tp}
	repos := map[string]string{}
	if orgPolicyRepo != "" {
		repos["default"] = orgPolicyRepo
	}
	modes := map[string]Resolution{}
	if mode != "" {
		modes["default"] = mode
	} else if orgPolicyRepo != "" {
		modes["default"] = ResolutionOrgFirst
	}
	return NewGitHubLoader(tps, repos, modes, apiURL, "", cacheTTL, nil, nil)
}

func TestGitHubLoader_RepoLevel(t *testing.T) {
	policyYAML := `
issuer: https://token.actions.githubusercontent.com
subject_pattern: "repo:myorg/myrepo:.*"
audience: https://sts.example.com
github:
  sources:
    - owner_id: "1001"
      repository_id: "2001"
  target:
    owner_id: "1001"
    repository_id: "2001"
permissions:
  contents: read
`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Expect: /repos/myorg/myrepo/contents/.github/sts/default/ci.sts.yaml
		if !strings.Contains(r.URL.Path, "myorg/myrepo") {
			t.Errorf("expected repo-level path, got %s", r.URL.Path)
		}
		if r.Header.Get("Accept") != "application/vnd.github.raw+json" {
			t.Errorf("unexpected Accept: %s", r.Header.Get("Accept"))
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(policyYAML))
	}))
	defer srv.Close()

	tp := &mockTokenProvider{token: "ghs_test"}
	// repo_first mode preserves the original assertion that the requesting
	// repo is fetched first. Under the new default (org_first) the org
	// policy repo would be probed first; that path is covered by the
	// resolution-matrix tests below.
	loader := testLoaderWithMode(tp, srv.URL, "sts-policies", ResolutionRepoFirst, 5*time.Minute)

	policy, err := loader.Load(context.Background(), loadRequest("myorg/myrepo", "default", "ci"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if policy == nil {
		t.Fatal("expected non-nil policy")
	}
	if policy.Issuer != "https://token.actions.githubusercontent.com" {
		t.Fatalf("unexpected issuer: %s", policy.Issuer)
	}
}

// In repo_first (legacy) mode, repo-local is tried first and falls back to
// the org policy repo on 404. Preserved for backwards compatibility.
func TestGitHubLoader_RepoFirst_FallsBackToOrgPolicyRepo(t *testing.T) {
	policyYAML := `
issuer: https://token.actions.githubusercontent.com
subject_pattern: "repo:myorg/.*"
audience: https://sts.example.com
github:
  sources:
    - owner_id: "1001"
      repository_id: "2001"
  target:
    owner_id: "1001"
    repository_id: "2001"
permissions:
  contents: read
`
	var pathsRequested []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pathsRequested = append(pathsRequested, r.URL.Path)
		// First request (repo-local) → 404. Subsequent (org repo) → 200.
		if strings.Contains(r.URL.Path, "myorg/myrepo/") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if !strings.Contains(r.URL.Path, "myorg/sts-policies/") {
			t.Errorf("fallback should hit org policy repo, got %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(policyYAML))
	}))
	defer srv.Close()

	tp := &mockTokenProvider{token: "ghs_test"}
	loader := testLoaderWithMode(tp, srv.URL, "sts-policies", ResolutionRepoFirst, 5*time.Minute)

	pol, err := loader.Load(context.Background(), loadRequest("myorg/myrepo", "default", "ci"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pol == nil {
		t.Fatal("expected policy from org repo fallback, got nil")
	}
	if !pol.Centralized() {
		t.Error("policy from org repo fallback must be marked Centralized()")
	}
	if len(pathsRequested) != 2 {
		t.Fatalf("expected 2 fetches (repo + org repo), got %d: %v", len(pathsRequested), pathsRequested)
	}

	// Two install tokens were minted: first scoped to the requesting repo,
	// second scoped to the org policy repo. Neither should ever be scoped
	// org-wide for the policy fetch step.
	if len(tp.scopes) != 2 {
		t.Fatalf("expected 2 token requests, got %d: %v", len(tp.scopes), tp.scopes)
	}
	if tp.scopes[0] != "myorg/myrepo" {
		t.Errorf("first policy-fetch token scope = %q, want %q", tp.scopes[0], "myorg/myrepo")
	}
	if tp.scopes[1] != "myorg/sts-policies" {
		t.Errorf("fallback policy-fetch token scope = %q, want %q", tp.scopes[1], "myorg/sts-policies")
	}
}

func TestGitHubLoader_RepoLevel_NoFallbackWhenOrgPolicyRepoUnset(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	tp := &mockTokenProvider{token: "ghs_test"}
	// No org policy repo configured → no fallback, returns nil.
	loader := testLoader(tp, srv.URL, "", 5*time.Minute)

	pol, err := loader.Load(context.Background(), loadRequest("myorg/myrepo", "default", "ci"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pol != nil {
		t.Errorf("expected nil policy, got %+v", pol)
	}
	if len(tp.scopes) != 1 {
		t.Errorf("expected single fetch attempt, got %d: %v", len(tp.scopes), tp.scopes)
	}
}

func TestGitHubLoader_NotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	tp := &mockTokenProvider{token: "ghs_test"}
	loader := testLoader(tp, srv.URL, "sts-policies", 5*time.Minute)

	policy, err := loader.Load(context.Background(), loadRequest("myorg/myrepo", "default", "ci"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if policy != nil {
		t.Fatal("expected nil policy for 404")
	}
}

func TestGitHubLoader_RequiresRepositoryScopeAndImmutableTargetIDs(t *testing.T) {
	loader := testLoader(&mockTokenProvider{token: "ghs_test"}, "http://localhost", "", 5*time.Minute)
	for _, request := range []LoadRequest{
		{Scope: "myorg", TargetOwnerID: "1001", TargetRepositoryID: "2001", AppName: "default", Identity: "ci"},
		{Scope: "myorg/myrepo", AppName: "default", Identity: "ci"},
		{Scope: "myorg/myrepo", TargetOwnerID: "1001", TargetRepositoryID: ".*", AppName: "default", Identity: "ci"},
	} {
		if _, err := loader.Load(context.Background(), request); err == nil {
			t.Fatalf("expected invalid load request to fail: %+v", request)
		}
	}
}

func TestGitHubLoader_RefusesIdentityOutsideThePolicyDirectory(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	identities := []string{
		"", ".", "..", "/ci", "ci/", "team//ci", "./ci", "team/./ci", "../ci", "team/../ci", "team/..",
		"../../../../../../attacker/evil/contents/p",
		"%2e%2e/ci", "ci?ref=evil", "ci#", `..\ci`,
	}
	for _, mode := range []Resolution{ResolutionOrgFirst, ResolutionRepoFirst, ResolutionOrgOnly} {
		for _, identity := range identities {
			t.Run(string(mode)+" "+identity, func(t *testing.T) {
				requests = 0
				tp := &mockTokenProvider{token: "ghs_test"}
				loader := testLoaderWithMode(tp, srv.URL, "sts-policies", mode, time.Minute)

				if _, err := loader.Load(context.Background(), loadRequest("myorg/myrepo", "default", identity)); err == nil {
					t.Errorf("Load(%q) error = nil, want a refusal", identity)
				}
				if requests != 0 || len(tp.scopes) != 0 {
					t.Errorf("Load(%q) made %d HTTP and %d token requests, want 0 and 0", identity, requests, len(tp.scopes))
				}
			})
		}
	}
}

func TestGitHubLoader_LoadsIdentityInsideThePolicyDirectory(t *testing.T) {
	for _, identity := range []string{"ci", "release-1.2", "a..b", "team/ci"} {
		t.Run(identity, func(t *testing.T) {
			var got string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = r.URL.Path
				w.WriteHeader(http.StatusNotFound)
			}))
			defer srv.Close()

			loader := testLoader(&mockTokenProvider{token: "ghs_test"}, srv.URL, "", time.Minute)
			if _, err := loader.Load(context.Background(), loadRequest("myorg/myrepo", "default", identity)); err != nil {
				t.Fatalf("Load(%q) error = %v, want nil", identity, err)
			}
			if want := "/repos/myorg/myrepo/contents/.github/sts/default/" + identity + ".sts.yaml"; got != want {
				t.Errorf("policy path = %q, want %q", got, want)
			}
		})
	}
}

func TestGitHubLoader_CacheHit(t *testing.T) {
	fetchCount := 0
	policyYAML := `
issuer: https://iss.example.com
subject: workload-1
audience: https://sts.example.com
permissions:
  contents: read
`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetchCount++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(policyYAML))
	}))
	defer srv.Close()

	tp := &mockTokenProvider{token: "ghs_test"}
	loader := testLoader(tp, srv.URL, "sts-policies", 5*time.Minute)

	// First call — cache miss.
	_, _ = loader.Load(context.Background(), loadRequest("myorg/myrepo", "default", "ci"))

	// Second call — cache hit.
	_, _ = loader.Load(context.Background(), loadRequest("myorg/myrepo", "default", "ci"))

	if fetchCount != 1 {
		t.Fatalf("expected 1 fetch (cached), got %d", fetchCount)
	}
}

func TestGitHubLoader_CacheIsolatedByImmutableTargetID(t *testing.T) {
	fetchCount := 0
	policyYAML := `
issuer: https://iss.example.com
subject: workload-1
audience: https://sts.example.com
permissions:
  contents: read
`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetchCount++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(policyYAML))
	}))
	defer srv.Close()

	loader := testLoader(&mockTokenProvider{token: "ghs_test"}, srv.URL, "", 5*time.Minute)
	first := LoadRequest{
		Scope: "myorg/myrepo", TargetOwnerID: "1001", TargetRepositoryID: "2001",
		AppName: "default", Identity: "ci",
	}
	second := first
	second.TargetRepositoryID = "9999"

	if _, err := loader.Load(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	if _, err := loader.Load(context.Background(), second); err != nil {
		t.Fatal(err)
	}
	if fetchCount != 2 {
		t.Fatalf("fetches = %d, want 2 for different target IDs", fetchCount)
	}
}

func TestGitHubLoader_RenamePreservingTargetIDUsesCache(t *testing.T) {
	fetchCount := 0
	policyYAML := `
issuer: https://iss.example.com
subject: workload-1
audience: https://sts.example.com
permissions:
  contents: read
`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetchCount++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(policyYAML))
	}))
	defer srv.Close()

	loader := testLoader(&mockTokenProvider{token: "ghs_test"}, srv.URL, "", 5*time.Minute)
	first := LoadRequest{
		Scope: "myorg/old-name", TargetOwnerID: "1001", TargetRepositoryID: "2001",
		AppName: "default", Identity: "ci",
	}
	renamed := first
	renamed.Scope = "myorg/new-name"

	if _, err := loader.Load(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	if _, err := loader.Load(context.Background(), renamed); err != nil {
		t.Fatal(err)
	}
	if fetchCount != 1 {
		t.Fatalf("fetches = %d, want 1 for unchanged target IDs", fetchCount)
	}
}

func TestGitHubLoader_ParseError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("not: [valid: yaml"))
	}))
	defer srv.Close()

	tp := &mockTokenProvider{token: "ghs_test"}
	loader := testLoader(tp, srv.URL, "sts-policies", 5*time.Minute)

	policy, err := loader.Load(context.Background(), loadRequest("myorg/myrepo", "default", "ci"))
	if err == nil {
		t.Fatal("expected error for parse failure, got nil")
	}
	if policy != nil {
		t.Fatal("expected nil policy for parse error")
	}
}

func TestGitHubLoader_MultiApp_UsesCorrectProvider(t *testing.T) {
	policyYAML := `
issuer: https://iss.example.com
subject: workload-1
audience: https://sts.example.com
permissions:
  contents: read
`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(policyYAML))
	}))
	defer srv.Close()

	// Create two providers — only app-b has a valid token.
	tpA := &mockTokenProvider{token: "", err: errForTest("app-a should not be called")}
	tpB := &mockTokenProvider{token: "ghs_correct"}
	tps := map[string]TokenProvider{"app-a": tpA, "app-b": tpB}

	loader := NewGitHubLoader(tps, nil, nil, srv.URL, "", 5*time.Minute, nil, nil)

	// Load for app-b should use tpB, not tpA.
	policy, err := loader.Load(context.Background(), loadRequest("myorg/myrepo", "app-b", "ci"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if policy == nil {
		t.Fatal("expected non-nil policy")
	}
}

func TestGitHubLoader_UnknownApp(t *testing.T) {
	tps := map[string]TokenProvider{"app-a": &mockTokenProvider{token: "ghs_test"}}
	loader := NewGitHubLoader(tps, nil, nil, "http://localhost", "", 5*time.Minute, nil, nil)

	_, err := loader.Load(context.Background(), loadRequest("myorg/myrepo", "nonexistent", "ci"))
	if err == nil {
		t.Fatal("expected error for unknown app")
	}
	if !strings.Contains(err.Error(), "no token provider configured for app") {
		t.Fatalf("unexpected error: %v", err)
	}
}

type testErr string

func errForTest(msg string) error { return testErr(msg) }
func (e testErr) Error() string   { return string(e) }

// fakeRepoMux serves policy files keyed by repo path. A nil/missing entry
// returns 404, mimicking GitHub's "file not found" response. Records the
// path of every request for call-order assertions.
type fakeRepoMux struct {
	files     map[string]string // repo path fragment ("myorg/myrepo/") → policy YAML body
	requested []string
}

func (f *fakeRepoMux) handler(t *testing.T) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.requested = append(f.requested, r.URL.Path)
		for prefix, body := range f.files {
			if strings.Contains(r.URL.Path, prefix) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(body))
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
	})
}

const samplePolicyYAML = `
issuer: https://token.actions.githubusercontent.com
subject_pattern: "repo:myorg/.*"
audience: https://sts.example.com
github:
  sources:
    - owner_id: "1001"
      repository_id: "2001"
  target:
    owner_id: "1001"
    repository_id: "2001"
permissions:
  contents: read
`

// TestPolicyResolution_Matrix walks every (mode × repo-file × org-file)
// combination and asserts the loader picks the correct source, sets
// centralized correctly, and (for org_first / org_only) does NOT fetch the
// repo-local file when the org has it.
func TestPolicyResolution_Matrix(t *testing.T) {
	const (
		repoPrefix = "/repos/myorg/myrepo/contents/"
		orgPrefix  = "/repos/myorg/sts-policies/contents/"
	)

	type expect struct {
		policyFound bool
		centralized bool
		// requestedPaths lists URL substrings expected to be hit, in order.
		// Use exact prefixes (repoPrefix/orgPrefix). An empty slice means
		// "exactly zero requests."
		requestedPaths []string
	}

	cases := []struct {
		name      string
		mode      Resolution
		repoHas   bool
		orgHas    bool
		want      expect
		wantError bool
	}{
		// ─── org_first ──────────────────────────────────────────────────
		{
			name: "org_first/both_present_org_wins",
			mode: ResolutionOrgFirst, repoHas: true, orgHas: true,
			want: expect{policyFound: true, centralized: true, requestedPaths: []string{orgPrefix}},
		},
		{
			name: "org_first/only_repo_falls_back",
			mode: ResolutionOrgFirst, repoHas: true, orgHas: false,
			want: expect{policyFound: true, centralized: false, requestedPaths: []string{orgPrefix, repoPrefix}},
		},
		{
			name: "org_first/only_org",
			mode: ResolutionOrgFirst, repoHas: false, orgHas: true,
			want: expect{policyFound: true, centralized: true, requestedPaths: []string{orgPrefix}},
		},
		{
			name: "org_first/neither",
			mode: ResolutionOrgFirst, repoHas: false, orgHas: false,
			want: expect{policyFound: false, requestedPaths: []string{orgPrefix, repoPrefix}},
		},

		// ─── repo_first (legacy) ────────────────────────────────────────
		{
			name: "repo_first/both_present_repo_wins",
			mode: ResolutionRepoFirst, repoHas: true, orgHas: true,
			want: expect{policyFound: true, centralized: false, requestedPaths: []string{repoPrefix}},
		},
		{
			name: "repo_first/only_repo",
			mode: ResolutionRepoFirst, repoHas: true, orgHas: false,
			want: expect{policyFound: true, centralized: false, requestedPaths: []string{repoPrefix}},
		},
		{
			name: "repo_first/only_org_falls_back",
			mode: ResolutionRepoFirst, repoHas: false, orgHas: true,
			want: expect{policyFound: true, centralized: true, requestedPaths: []string{repoPrefix, orgPrefix}},
		},
		{
			name: "repo_first/neither",
			mode: ResolutionRepoFirst, repoHas: false, orgHas: false,
			want: expect{policyFound: false, requestedPaths: []string{repoPrefix, orgPrefix}},
		},

		// ─── org_only (strict) ──────────────────────────────────────────
		{
			name: "org_only/both_present_org_wins_repo_never_fetched",
			mode: ResolutionOrgOnly, repoHas: true, orgHas: true,
			want: expect{policyFound: true, centralized: true, requestedPaths: []string{orgPrefix}},
		},
		{
			name: "org_only/only_repo_denied",
			mode: ResolutionOrgOnly, repoHas: true, orgHas: false,
			want: expect{policyFound: false, requestedPaths: []string{orgPrefix}},
		},
		{
			name: "org_only/only_org",
			mode: ResolutionOrgOnly, repoHas: false, orgHas: true,
			want: expect{policyFound: true, centralized: true, requestedPaths: []string{orgPrefix}},
		},
		{
			name: "org_only/neither",
			mode: ResolutionOrgOnly, repoHas: false, orgHas: false,
			want: expect{policyFound: false, requestedPaths: []string{orgPrefix}},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{}
			if tc.repoHas {
				files["myorg/myrepo/"] = samplePolicyYAML
			}
			if tc.orgHas {
				files["myorg/sts-policies/"] = samplePolicyYAML
			}
			fake := &fakeRepoMux{files: files}
			srv := httptest.NewServer(fake.handler(t))
			defer srv.Close()

			tp := &mockTokenProvider{token: "ghs_test"}
			loader := testLoaderWithMode(tp, srv.URL, "sts-policies", tc.mode, 5*time.Minute)

			pol, err := loader.Load(context.Background(), loadRequest("myorg/myrepo", "default", "ci"))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if (pol != nil) != tc.want.policyFound {
				t.Fatalf("policy found=%v, want %v", pol != nil, tc.want.policyFound)
			}
			if pol != nil && pol.Centralized() != tc.want.centralized {
				t.Errorf("centralized=%v, want %v", pol.Centralized(), tc.want.centralized)
			}

			// Verify the call order matches expectations exactly. This
			// catches modes that probe the wrong source first.
			if len(fake.requested) != len(tc.want.requestedPaths) {
				t.Fatalf("got %d requests %v, want %d %v",
					len(fake.requested), fake.requested,
					len(tc.want.requestedPaths), tc.want.requestedPaths)
			}
			for i, want := range tc.want.requestedPaths {
				if !strings.Contains(fake.requested[i], want) {
					t.Errorf("request %d = %q, want substring %q",
						i, fake.requested[i], want)
				}
			}
		})
	}
}

// TestPolicyResolution_OrgFirst_DoesNotFetchRepoOnHit makes the
// security-critical assertion explicit: when the org has the file in
// org_first mode, the repo is NEVER probed. A repo owner cannot trigger a
// policy fetch against their own repo as a side channel.
func TestPolicyResolution_OrgFirst_DoesNotFetchRepoOnHit(t *testing.T) {
	fake := &fakeRepoMux{files: map[string]string{
		"myorg/myrepo/":       samplePolicyYAML, // would shadow under repo_first
		"myorg/sts-policies/": samplePolicyYAML,
	}}
	srv := httptest.NewServer(fake.handler(t))
	defer srv.Close()

	tp := &mockTokenProvider{token: "ghs_test"}
	loader := testLoaderWithMode(tp, srv.URL, "sts-policies", ResolutionOrgFirst, 5*time.Minute)

	pol, err := loader.Load(context.Background(), loadRequest("myorg/myrepo", "default", "ci"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pol == nil || !pol.Centralized() {
		t.Fatal("org_first with both files: policy must be from org repo (centralized=true)")
	}
	for _, p := range fake.requested {
		if strings.Contains(p, "myorg/myrepo/") {
			t.Errorf("repo-local must not be fetched when org has the file; saw %s", p)
		}
	}
	for _, scope := range tp.scopes {
		if scope == "myorg/myrepo" {
			t.Errorf("repo-local installation token must not be minted; saw scope %q", scope)
		}
	}
}

// TestPolicyResolution_OrgOnly_NeverFallsBack asserts org_only does not
// silently fall through to repo-local when the org file is missing.
func TestPolicyResolution_OrgOnly_NeverFallsBack(t *testing.T) {
	fake := &fakeRepoMux{files: map[string]string{
		"myorg/myrepo/": samplePolicyYAML, // would otherwise be a fallback
	}}
	srv := httptest.NewServer(fake.handler(t))
	defer srv.Close()

	tp := &mockTokenProvider{token: "ghs_test"}
	loader := testLoaderWithMode(tp, srv.URL, "sts-policies", ResolutionOrgOnly, 5*time.Minute)

	pol, err := loader.Load(context.Background(), loadRequest("myorg/myrepo", "default", "ci"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pol != nil {
		t.Fatal("org_only must not fall back to repo-local")
	}
	for _, p := range fake.requested {
		if strings.Contains(p, "myorg/myrepo/") {
			t.Errorf("repo-local must not be fetched in org_only mode; saw %s", p)
		}
	}
}

// TestPolicyResolution_DefaultIsOrgFirst confirms the loader applies
// org_first when no mode is set explicitly.
func TestPolicyResolution_DefaultIsOrgFirst(t *testing.T) {
	fake := &fakeRepoMux{files: map[string]string{
		"myorg/myrepo/":       samplePolicyYAML,
		"myorg/sts-policies/": samplePolicyYAML,
	}}
	srv := httptest.NewServer(fake.handler(t))
	defer srv.Close()

	tp := &mockTokenProvider{token: "ghs_test"}
	// Pass empty mode — the helper still seeds org_first via the default
	// branch, mirroring how config.Validate populates the field.
	loader := testLoader(tp, srv.URL, "sts-policies", 5*time.Minute)

	pol, err := loader.Load(context.Background(), loadRequest("myorg/myrepo", "default", "ci"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pol == nil || !pol.Centralized() {
		t.Fatal("default mode must behave like org_first (org wins on collision)")
	}
}

// TestPolicyResolution_NoOrgRepo_RepoOnly verifies that with no org policy
// repo configured, only the requesting repo is consulted regardless of mode.
func TestPolicyResolution_NoOrgRepo_RepoOnly(t *testing.T) {
	fake := &fakeRepoMux{files: map[string]string{
		"myorg/myrepo/": samplePolicyYAML,
	}}
	srv := httptest.NewServer(fake.handler(t))
	defer srv.Close()

	tp := &mockTokenProvider{token: "ghs_test"}
	loader := testLoader(tp, srv.URL, "", 5*time.Minute)

	pol, err := loader.Load(context.Background(), loadRequest("myorg/myrepo", "default", "ci"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pol == nil {
		t.Fatal("expected policy from requesting repo")
	}
	if pol.Centralized() {
		t.Error("repo-only fetch must not be marked centralized")
	}
	if len(fake.requested) != 1 {
		t.Fatalf("expected exactly 1 fetch (repo only), got %d: %v",
			len(fake.requested), fake.requested)
	}
}

// refusingTokenProvider refuses tokens for one repository, the way GitHub
// refuses a repository missing from the installation, and mints for any
// other.
type refusingTokenProvider struct {
	refused string
	err     error
	scopes  []string
}

func (p *refusingTokenProvider) GetInstallationToken(_ context.Context, scope string, _ map[string]string, _ []string, _ string) (string, string, error) {
	p.scopes = append(p.scopes, scope)
	if scope == p.refused {
		return "", "", p.err
	}
	return "ghs_test", "", nil
}

// TestPolicyResolution_OrgPolicyRepoRefused_FailsClosed asserts that an org
// policy repository the installation cannot reach fails the lookup in every
// mode, names org_policy_repo, and is never replaced by the repo-local file.
func TestPolicyResolution_OrgPolicyRepoRefused_FailsClosed(t *testing.T) {
	tests := []struct {
		name       string
		mode       Resolution
		wantScopes []string
	}{
		{name: "org_first does not fall back", mode: ResolutionOrgFirst, wantScopes: []string{"myorg/sts-policies"}},
		{name: "repo_first fails after a repo-local miss", mode: ResolutionRepoFirst, wantScopes: []string{"myorg/myrepo", "myorg/sts-policies"}},
		{name: "org_only fails", mode: ResolutionOrgOnly, wantScopes: []string{"myorg/sts-policies"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// repo_first only reaches the org repo after a repo-local miss,
			// so only the other modes get a repo-local file to ignore.
			files := map[string]string{"myorg/myrepo/": samplePolicyYAML}
			if tt.mode == ResolutionRepoFirst {
				files = nil
			}
			fake := &fakeRepoMux{files: files}
			srv := httptest.NewServer(fake.handler(t))
			defer srv.Close()

			refusal := errForTest("cannot access repository")
			tp := &refusingTokenProvider{refused: "myorg/sts-policies", err: refusal}
			loader := testLoaderWithMode(tp, srv.URL, "sts-policies", tt.mode, 5*time.Minute)

			pol, err := loader.Load(context.Background(), loadRequest("myorg/myrepo", "default", "ci"))
			if pol != nil {
				t.Fatalf("policy = %+v, want nil", pol)
			}
			var orgRepoErr *OrgPolicyRepoError
			if !errors.As(err, &orgRepoErr) {
				t.Fatalf("error = %v (%T), want *OrgPolicyRepoError", err, err)
			}
			if orgRepoErr.App != "default" || orgRepoErr.Repository != "myorg/sts-policies" {
				t.Errorf("error names app %q repository %q, want %q %q", orgRepoErr.App, orgRepoErr.Repository, "default", "myorg/sts-policies")
			}
			if !errors.Is(err, refusal) {
				t.Errorf("error %v does not wrap the refusal", err)
			}
			if !strings.Contains(err.Error(), `org policy repository "myorg/sts-policies" (org_policy_repo of app "default")`) {
				t.Errorf("error does not name org_policy_repo: %v", err)
			}
			if !slices.Equal(tp.scopes, tt.wantScopes) {
				t.Errorf("token scopes = %v, want %v", tp.scopes, tt.wantScopes)
			}
		})
	}
}

// TestPolicyResolution_RepoRefused_NotReportedAsOrgPolicyRepo asserts that a
// refusal on the requesting repository is not blamed on org_policy_repo.
func TestPolicyResolution_RepoRefused_NotReportedAsOrgPolicyRepo(t *testing.T) {
	fake := &fakeRepoMux{}
	srv := httptest.NewServer(fake.handler(t))
	defer srv.Close()

	refusal := errForTest("cannot access repository")
	tp := &refusingTokenProvider{refused: "myorg/myrepo", err: refusal}
	loader := testLoaderWithMode(tp, srv.URL, "sts-policies", ResolutionOrgFirst, 5*time.Minute)

	_, err := loader.Load(context.Background(), loadRequest("myorg/myrepo", "default", "ci"))
	if !errors.Is(err, refusal) {
		t.Fatalf("error = %v, want the refusal", err)
	}
	var orgRepoErr *OrgPolicyRepoError
	if errors.As(err, &orgRepoErr) {
		t.Errorf("error = %v, want it not to blame org_policy_repo", err)
	}
}
