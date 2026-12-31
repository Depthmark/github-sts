package handler

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestPolicyValidationHandler_ValidRawYAML(t *testing.T) {
	body := []byte(`issuer: https://token.actions.githubusercontent.com
audience: https://sts.example.com
subject: repo:org@123456/repo@456789:ref:refs/heads/main
github:
  sources:
    - owner_id: "123456"
      repository_id: "456789"
  target:
    owner_id: "123456"
    repository_id: "456789"
permissions:
  contents: read
`)
	req := httptest.NewRequest(http.MethodPost, "/sts/v1/trust-policy/validate", bytes.NewReader(body))
	w := httptest.NewRecorder()
	NewPolicyValidationHandler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", w.Code, w.Body.String())
	}
	var resp PolicyValidationResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !resp.Valid {
		t.Fatalf("valid = false, diagnostics=%+v", resp.Diagnostics)
	}
	if resp.Formatted == "" {
		t.Fatalf("formatted YAML missing")
	}
}

func TestPolicyValidationHandler_JSONRequest(t *testing.T) {
	payload := PolicyValidationRequest{Content: `issuer: https://token.actions.githubusercontent.com
audience: https://sts.example.com
subject: repo:org@123456/repo@456789:ref:refs/heads/main
github:
  sources:
    - owner_id: "123456"
      repository_id: "456789"
  target:
    owner_id: "123456"
    repository_id: "456789"
permissions:
  contents: read
`}
	buf, _ := json.Marshal(payload)
	req := httptest.NewRequest(http.MethodPost, "/sts/v1/trust-policy/validate", bytes.NewReader(buf))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	NewPolicyValidationHandler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", w.Code, w.Body.String())
	}
}

// policyOverThePatternLimit is a 3 KB policy whose pattern takes 3 million
// steps, which Go would expand to hundreds of megabytes.
func policyOverThePatternLimit() string {
	return "issuer: https://iss.example.com\naudience: https://sts.example.com\npermissions:\n  contents: read\n" +
		"subject_pattern: '(?:" + strings.Repeat("a", 3000) + "){1000}'\n"
}

func TestPolicyValidationHandler_PolicyOverThePatternLimitStaysSmall(t *testing.T) {
	const parallel, maxAllocated = 10, 200 << 20
	h := NewPolicyValidationHandler()
	recorders := make([]*httptest.ResponseRecorder, parallel)

	// TotalAlloc counts garbage too, so it bounds the heap at any moment.
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	var wg sync.WaitGroup
	for i := range recorders {
		recorders[i] = httptest.NewRecorder()
		wg.Go(func() {
			h.ServeHTTP(recorders[i], httptest.NewRequest(http.MethodPost, "/sts/v1/trust-policy/validate",
				strings.NewReader(policyOverThePatternLimit())))
		})
	}
	wg.Wait()
	runtime.ReadMemStats(&after)

	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > maxAllocated {
		t.Errorf("%d requests allocated %d bytes, want at most %d", parallel, allocated, maxAllocated)
	}
	for _, w := range recorders {
		if w.Code != http.StatusUnprocessableEntity {
			t.Fatalf("status = %d, want 422; body=%.200s", w.Code, w.Body.String())
		}
		for _, want := range []string{"subject_pattern", "limit of 10000 steps"} {
			if !strings.Contains(w.Body.String(), want) {
				t.Errorf("body = %.200s, want it to contain %q", w.Body.String(), want)
			}
		}
	}
}

// policyOfKeys is a policy of distinct keys. The YAML decoder compares every key
// with every other one: 1 MB of them held a CPU core for 107 seconds.
func policyOfKeys(count int) string {
	var b strings.Builder
	for i := range count {
		fmt.Fprintf(&b, "k%d: 1\n", i)
	}
	return b.String()
}

// policyWithAlias is an otherwise valid policy whose target repository is an
// alias of its source. It stands for the aliased long value that, before the
// refusal, expanded into a megabyte-scale reply.
func policyWithAlias() string {
	return "issuer: https://token.actions.githubusercontent.com\n" +
		"subject: workload-1\naudience: https://sts.example.com\n" +
		"permissions: {contents: read}\n" +
		"github:\n  sources: [&r {owner_id: \"1\", repository_id: \"2\"}]\n  target: *r\n"
}

// One diagnostic proves the policy was refused before it was decoded or
// linted: the linter answers one diagnostic per unknown key.
func TestPolicyValidationHandler_PolicyOverASizeLimit(t *testing.T) {
	tests := []struct {
		name   string
		policy string
		want   string
	}{
		{name: "bytes", policy: policyOfKeys(10_000), want: "limit of 32768 bytes"},
		{name: "keys", policy: policyOfKeys(101), want: "limit of 100 keys"},
		// An alias of one long value is how a policy under both limits still
		// expands to megabytes once decoded. Refusing it keeps the reply the
		// size of one diagnostic instead of the expansion.
		{name: "alias", policy: policyWithAlias(), want: "aliases are not allowed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			NewPolicyValidationHandler().ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/sts/v1/trust-policy/validate",
				strings.NewReader(tt.policy)))

			if w.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status = %d, want 422; body=%.200s", w.Code, w.Body.String())
			}
			// The reply is one diagnostic that names the limit, never the
			// refused policy expanded. A few hundred bytes is ample.
			if w.Body.Len() > 4096 {
				t.Errorf("reply is %d bytes, want it bounded to one diagnostic", w.Body.Len())
			}
			resp := decodeValidationResponse(t, w.Body.Bytes())
			if len(resp.Diagnostics) != 1 {
				t.Fatalf("diagnostics = %d, want 1", len(resp.Diagnostics))
			}
			got := resp.Diagnostics[0]
			if got.Code != DiagnosticPolicyValidationError || !strings.Contains(got.Message, tt.want) {
				t.Errorf("diagnostic = %s %q, want %s naming the %s", got.Code, got.Message, DiagnosticPolicyValidationError, tt.want)
			}
		})
	}
}

func TestPolicyValidationHandler_InvalidYAML(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/sts/v1/trust-policy/validate", bytes.NewBufferString("not: [valid: yaml"))
	w := httptest.NewRecorder()
	NewPolicyValidationHandler().ServeHTTP(w, req)

	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422", w.Code)
	}
	resp := decodeValidationResponse(t, w.Body.Bytes())
	if resp.Valid || resp.Diagnostics[0].Code != "yaml_parse_error" {
		t.Fatalf("unexpected response: %+v", resp)
	}
}

func TestPolicyValidationHandler_UnknownFieldAndSubjectConflict(t *testing.T) {
	body := `issuer: https://token.actions.githubusercontent.com
audience: https://sts.example.com
subject: repo:org@123456/repo@456789:ref:refs/heads/main
subject_pattern: repo:org@123456/repo@456789:.*
unexpected: true
github:
  sources:
    - owner_id: "123456"
      repository_id: "456789"
  target:
    owner_id: "123456"
    repository_id: "456789"
permissions:
  contents: read
`
	req := httptest.NewRequest(http.MethodPost, "/sts/v1/trust-policy/validate", bytes.NewBufferString(body))
	w := httptest.NewRecorder()
	NewPolicyValidationHandler().ServeHTTP(w, req)

	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422", w.Code)
	}
	resp := decodeValidationResponse(t, w.Body.Bytes())
	if !hasDiagnostic(resp, "unknown_field") || !hasDiagnostic(resp, "subject_conflict") {
		t.Fatalf("expected unknown_field and subject_conflict diagnostics, got %+v", resp.Diagnostics)
	}
}

func TestPolicyValidationHandler_RequiresGitHubRelationship(t *testing.T) {
	body := `issuer: https://token.actions.githubusercontent.com
audience: https://sts.example.com
subject: repo:org@123456/repo@456789:ref:refs/heads/main
permissions:
  contents: read
`
	req := httptest.NewRequest(http.MethodPost, "/sts/v1/trust-policy/validate", bytes.NewBufferString(body))
	w := httptest.NewRecorder()
	NewPolicyValidationHandler().ServeHTTP(w, req)

	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422", w.Code)
	}
	if resp := decodeValidationResponse(t, w.Body.Bytes()); !hasDiagnostic(resp, "policy_validation_error") {
		t.Fatalf("expected policy_validation_error, got %+v", resp.Diagnostics)
	}
}

func TestPolicyValidationHandler_RejectsRepositories(t *testing.T) {
	body := `issuer: https://issuer.example.com
audience: https://sts.example.com
subject: workload-1
repositories:
  - repo-a
permissions:
  contents: read
`
	req := httptest.NewRequest(http.MethodPost, "/sts/v1/trust-policy/validate", bytes.NewBufferString(body))
	w := httptest.NewRecorder()
	NewPolicyValidationHandler().ServeHTTP(w, req)

	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422", w.Code)
	}
	if resp := decodeValidationResponse(t, w.Body.Bytes()); !hasDiagnostic(resp, "repositories_unsupported") {
		t.Fatalf("expected repositories_unsupported, got %+v", resp.Diagnostics)
	}
}

func decodeValidationResponse(t *testing.T, body []byte) PolicyValidationResponse {
	t.Helper()
	var resp PolicyValidationResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode: %v body=%s", err, body)
	}
	return resp
}

func hasDiagnostic(resp PolicyValidationResponse, code string) bool {
	for _, d := range resp.Diagnostics {
		if d.Code == code {
			return true
		}
	}
	return false
}

// The trust-policy field list is written down three times: the yaml tags on
// policy.TrustPolicy, the published JSON Schema's top-level properties, and
// the known map in lintPolicyShape. The first two are pinned to each other by
// tests in internal/policy. This pins the third.
//
// The failure this prevents is quiet. A field added to the struct and the
// schema but not to lintPolicyShape makes the validation endpoint report
// "unknown trust policy field" for a field the exchange path accepts, so the
// endpoint tells users their working policy is broken.
func TestLintPolicyShapeKnownFieldsMatchSchema(t *testing.T) {
	raw, err := os.ReadFile("../policy/yaml/schema_v1.json")
	if err != nil {
		t.Fatalf("read schema: %v", err)
	}
	var schema struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatalf("parse schema: %v", err)
	}
	if len(schema.Properties) == 0 {
		t.Fatal("schema has no top-level properties")
	}

	// lintPolicyShape owns the list; reach for it the same way the handler
	// does rather than restating it here, or this test pins a copy.
	known := knownPolicyFields()

	for field := range schema.Properties {
		if !known[field] {
			t.Errorf("schema declares %q but lintPolicyShape rejects it as unknown", field)
		}
	}
	for field := range known {
		if _, ok := schema.Properties[field]; !ok {
			// repositories is the deliberate exception: lintPolicyShape
			// recognises it in order to emit a specific diagnostic saying it
			// is unsupported, while the schema omits it so
			// additionalProperties:false rejects it outright.
			if field == "repositories" {
				continue
			}
			t.Errorf("lintPolicyShape accepts %q but the schema omits it", field)
		}
	}
}
