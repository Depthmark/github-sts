package bundle

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/depthmark/github-sts/internal/metrics"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// crossOrgBaselineTarball is the example baseline with one exception that lets
// 9001/9002 deploy to 123456/456789 until expiresAt. edit may change the Rego.
func crossOrgBaselineTarball(t *testing.T, expiresAt time.Time, edit func(string) string) []byte {
	t.Helper()
	regoSource, err := os.ReadFile("../../policies/example_enterprise_baseline.rego")
	if err != nil {
		t.Fatalf("read example baseline: %v", err)
	}
	raw, err := os.ReadFile("../../policies/example_data.json")
	if err != nil {
		t.Fatalf("read example baseline data: %v", err)
	}
	var data map[string]any
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatalf("parse example baseline data: %v", err)
	}
	_, _, exception := validEnterpriseExceptionData(expiresAt.Add(-24 * time.Hour))
	exception["identity"] = "deploy"
	exception["permission_ceiling"] = map[string]any{"contents": "read", "deployments": "write", "statuses": "write"}
	config := data["sts"].(map[string]any)["enterprise_config"].(map[string]any)["v1"].(map[string]any)
	config["cross_org_exceptions"] = []any{exception}
	config["approved_source_owner_ids"].(map[string]any)["9001"] = true
	dataJSON, err := json.Marshal(data)
	if err != nil {
		t.Fatalf("marshal data: %v", err)
	}
	policy := string(regoSource)
	if edit != nil {
		policy = edit(policy)
	}
	return buildTarball(t, map[string]string{
		"/policies/baseline.rego": policy,
		"/data.json":              string(dataJSON),
		"/.manifest":              `{"revision":"1"}`,
	})
}

func crossOrgManager(t *testing.T, tarball []byte, logs *bytes.Buffer) *LiveManager {
	t.Helper()
	path := filepath.Join(t.TempDir(), "bundle.tar.gz")
	if err := os.WriteFile(path, tarball, 0o600); err != nil {
		t.Fatalf("write bundle: %v", err)
	}
	return NewLiveManager(FilesystemLoader{}, Source{Raw: "file://" + path}, VerifyConfig{},
		slog.New(slog.NewJSONHandler(logs, nil)),
		LiveOpts{Name: t.Name(), Mandatory: true, ExpectedPolicyRevision: "1", MaxStaleness: 10 * time.Minute, FailMode: "closed"})
}

func evalDeploy(t *testing.T, m *LiveManager, sourceOwnerID, sourceRepositoryID string) PackageDecision {
	t.Helper()
	input := examplePolicyInput(loadExampleTrustPolicy(t, "deploy"), "example-org/example-repo", "deploy", "example-org/example-repo", "example-repo")
	input.SourceIdentity.RepositoryOwnerID = sourceOwnerID
	input.SourceIdentity.RepositoryID = sourceRepositoryID
	input.YAMLPolicy.GitHub.Sources = []InputGitHubRepository{{OwnerID: sourceOwnerID, RepositoryID: sourceRepositoryID}}
	input.Requested.Permissions = map[string]string{"contents": "read"}
	d, err := m.Eval(context.Background(), input)
	if err != nil {
		t.Fatalf("Eval source %s/%s: %v", sourceOwnerID, sourceRepositoryID, err)
	}
	if len(d.Packages) != 1 {
		t.Fatalf("package decisions = %+v, want 1", d.Packages)
	}
	return d.Packages[0]
}

func expiredWarnings(t *testing.T, logs *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for line := range strings.Lines(logs.String()) {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("parse log line %q: %v", line, err)
		}
		if entry["level"] == "WARN" && entry["exception_id"] != nil {
			out = append(out, entry)
		}
	}
	return out
}

func TestLiveManager_ExceptionExpiresBetweenReloads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs bytes.Buffer
		m := crossOrgManager(t, crossOrgBaselineTarball(t, time.Now().Add(time.Hour), nil), &logs)
		if err := m.Init(context.Background()); err != nil {
			t.Fatalf("Init: %v", err)
		}
		if pd := evalDeploy(t, m, "9001", "9002"); !pd.Allow || pd.ExceptionID != "xorg-001" {
			t.Fatalf("excepted exchange before expiry = %+v, want allow by xorg-001", pd)
		}
		if got := expiredWarnings(t, &logs); len(got) != 0 {
			t.Fatalf("warnings before expiry = %v, want none", got)
		}

		time.Sleep(time.Hour)
		for range 2 {
			if _, err := m.Reload(context.Background()); err != nil {
				t.Fatalf("Reload after expiry: %v", err)
			}
			if pd := evalDeploy(t, m, "123456", "456789"); !pd.Allow {
				t.Fatalf("unrelated exchange = %+v, want allow", pd)
			}
			if pd := evalDeploy(t, m, "9001", "9002"); pd.Allow || pd.RuleID != "sts.relationship.cross_org" {
				t.Fatalf("excepted exchange after expiry = %+v, want deny by sts.relationship.cross_org", pd)
			}
			time.Sleep(5 * time.Minute)
		}
		if got := expiredWarnings(t, &logs); len(got) != 1 || got[0]["exception_id"] != "xorg-001" {
			t.Fatalf("warnings after two reloads = %v, want one for xorg-001", got)
		}
	})
}

func TestLiveManager_InitWithExpiredException(t *testing.T) {
	// The declared known-good context may itself rest on the expired record.
	crossOrgAdmission := func(policy string) string {
		return strings.NewReplacer(
			`"identity": "ci"`, `"identity": "deploy"`,
			"\"source\": {\n\t\t\t\"owner_id\": \"123456\",\n\t\t\t\"repository_id\": \"456789\"",
			"\"source\": {\n\t\t\t\"owner_id\": \"9001\",\n\t\t\t\"repository_id\": \"9002\"",
		).Replace(policy)
	}
	// A custom rule may read the data document instead of input.authorization.
	readsData := func(policy string) string {
		return strings.ReplaceAll(policy, "in input.authorization.cross_org_exceptions", "in config.cross_org_exceptions")
	}
	tests := []struct {
		name string
		edit func(string) string
	}{
		{name: "example baseline"},
		{name: "admission context covered by the expired record", edit: crossOrgAdmission},
		{name: "rule reads exceptions from data", edit: readsData},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.edit != nil {
				src, err := os.ReadFile("../../policies/example_enterprise_baseline.rego")
				if err != nil {
					t.Fatal(err)
				}
				if tt.edit(string(src)) == string(src) {
					t.Fatal("edit no longer matches the example baseline")
				}
			}
			var logs bytes.Buffer
			m := crossOrgManager(t, crossOrgBaselineTarball(t, time.Now().Add(-time.Hour), tt.edit), &logs)
			if err := m.Init(context.Background()); err != nil {
				t.Fatalf("Init: %v", err)
			}
			if pd := evalDeploy(t, m, "9001", "9002"); pd.Allow || pd.RuleID != "sts.relationship.cross_org" {
				t.Fatalf("excepted exchange = %+v, want deny by sts.relationship.cross_org", pd)
			}
			if pd := evalDeploy(t, m, "123456", "456789"); !pd.Allow {
				t.Fatalf("unrelated exchange = %+v, want allow", pd)
			}
			if got := expiredWarnings(t, &logs); len(got) != 1 || got[0]["exception_id"] != "xorg-001" {
				t.Fatalf("warnings = %v, want one for xorg-001", got)
			}
			if got := testutil.ToFloat64(metrics.BundlePolicyExceptionsTotal.WithLabelValues(m.name, m.Digest(), "expired")); got != 1 {
				t.Fatalf(`exceptions{status="expired"} = %v, want 1`, got)
			}
		})
	}
}
