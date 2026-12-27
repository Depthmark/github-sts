package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/depthmark/github-sts/internal/help"
	"github.com/depthmark/github-sts/internal/policy"
	"gopkg.in/yaml.v3"
)

const maxValidationBodyBytes = 1 << 20

type PolicyValidationRequest struct {
	Content  string `json:"content"`
	Filename string `json:"filename,omitempty"`
}

type PolicyValidationResponse struct {
	Valid       bool               `json:"valid"`
	Diagnostics []PolicyDiagnostic `json:"diagnostics"`
	Formatted   string             `json:"formatted,omitempty"`
}

// PolicyDiagnostic is one finding about a policy. Message is the specific
// finding in English; Help says what to do about Code, in the languages the
// request's Accept-Language picked.
type PolicyDiagnostic struct {
	Severity string    `json:"severity"`
	Code     string    `json:"code"`
	Message  string    `json:"message"`
	Path     string    `json:"path,omitempty"`
	Line     int       `json:"line,omitempty"`
	Column   int       `json:"column,omitempty"`
	Help     help.Text `json:"help,omitempty"`
}

// Diagnostic codes returned in PolicyDiagnostic.Code. Editor tooling
// branches on them, so they are a stable public API like the Code constants.
const (
	DiagnosticYAMLParseError          = "yaml_parse_error"
	DiagnosticInvalidDocument         = "invalid_document"
	DiagnosticPolicyValidationError   = "policy_validation_error"
	DiagnosticUnknownField            = "unknown_field"
	DiagnosticSubjectConflict         = "subject_conflict"
	DiagnosticRepositoriesUnsupported = "repositories_unsupported"
)

// PolicyValidationHandler validates/lints trust-policy YAML for editor tooling.
// It intentionally evaluates only the YAML policy contract; it does not read
// enterprise Rego bundles or expose exception inventory.
type PolicyValidationHandler struct {
	declaredGitHubIssuers []string
}

// NewPolicyValidationHandler creates the handler. declaredGitHubIssuers lists
// the issuers from oidc.github_issuers, so the answer matches the broker's.
func NewPolicyValidationHandler(declaredGitHubIssuers ...string) *PolicyValidationHandler {
	return &PolicyValidationHandler{declaredGitHubIssuers: declaredGitHubIssuers}
}

func (h *PolicyValidationHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeError(w, r, http.StatusMethodNotAllowed, ErrorResponse{Error: "method not allowed", Code: CodeMethodNotAllowed})
		return
	}
	content, err := readValidationContent(r)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, ErrorResponse{Error: err.Error(), Code: CodeBadRequest})
		return
	}
	resp := validatePolicyContent(content, h.declaredGitHubIssuers)
	addDiagnosticHelp(w, r, resp.Diagnostics)
	status := http.StatusOK
	if !resp.Valid {
		status = http.StatusUnprocessableEntity
	}
	writeJSON(w, status, resp)
}

// addDiagnosticHelp gives each diagnostic the help text for its code, in the
// languages the request's Accept-Language picks (ADR 0021).
func addDiagnosticHelp(w http.ResponseWriter, r *http.Request, diagnostics []PolicyDiagnostic) {
	langs := help.Negotiate(r.Header.Get("Accept-Language"))
	added := false
	for i := range diagnostics {
		diagnostics[i].Help = help.For(diagnostics[i].Code, langs)
		added = added || diagnostics[i].Help != nil
	}
	if added {
		setHelpLanguage(w, langs)
	}
}

func readValidationContent(r *http.Request) (string, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxValidationBodyBytes+1))
	if err != nil {
		return "", fmt.Errorf("reading request body: %w", err)
	}
	if len(body) > maxValidationBodyBytes {
		return "", fmt.Errorf("request body exceeds %d bytes", maxValidationBodyBytes)
	}
	if strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		var req PolicyValidationRequest
		if err := json.Unmarshal(body, &req); err != nil {
			return "", fmt.Errorf("parsing JSON validation request: %w", err)
		}
		if strings.TrimSpace(req.Content) == "" {
			return "", fmt.Errorf("content is required")
		}
		return req.Content, nil
	}
	if strings.TrimSpace(string(body)) == "" {
		return "", fmt.Errorf("request body is required")
	}
	return string(body), nil
}

func validatePolicyContent(content string, declaredGitHubIssuers []string) PolicyValidationResponse {
	// First, because the linter answers one diagnostic per unknown field: a
	// policy over the size limit would get a reply 30 times its size.
	pol, policyErr := policy.ParsePolicy([]byte(content), declaredGitHubIssuers...)
	if errors.Is(policyErr, policy.ErrPolicyTooLarge) {
		return PolicyValidationResponse{Valid: false, Diagnostics: []PolicyDiagnostic{{
			Severity: "error",
			Code:     DiagnosticPolicyValidationError,
			Message:  policyErr.Error(),
		}}}
	}

	diagnostics := make([]PolicyDiagnostic, 0)
	var root yaml.Node
	if err := yaml.Unmarshal([]byte(content), &root); err != nil {
		return PolicyValidationResponse{Valid: false, Diagnostics: []PolicyDiagnostic{{
			Severity: "error",
			Code:     DiagnosticYAMLParseError,
			Message:  err.Error(),
		}}}
	}
	doc := documentMapping(&root)
	if doc == nil {
		return PolicyValidationResponse{Valid: false, Diagnostics: []PolicyDiagnostic{{
			Severity: "error",
			Code:     DiagnosticInvalidDocument,
			Message:  "trust policy must be a YAML object",
		}}}
	}
	diagnostics = append(diagnostics, lintPolicyShape(doc)...)

	if policyErr != nil {
		diagnostics = append(diagnostics, PolicyDiagnostic{
			Severity: "error",
			Code:     DiagnosticPolicyValidationError,
			Message:  policyErr.Error(),
		})
	}
	valid := true
	for _, d := range diagnostics {
		if d.Severity == "error" {
			valid = false
			break
		}
	}
	resp := PolicyValidationResponse{Valid: valid, Diagnostics: diagnostics}
	if valid && pol != nil {
		if formatted, err := yaml.Marshal(pol); err == nil {
			resp.Formatted = string(formatted)
		}
	}
	return resp
}

func documentMapping(root *yaml.Node) *yaml.Node {
	if root.Kind == yaml.DocumentNode && len(root.Content) == 1 {
		root = root.Content[0]
	}
	if root.Kind != yaml.MappingNode {
		return nil
	}
	return root
}

// knownPolicyFields is the set of top-level keys lintPolicyShape recognises.
// It must stay in step with the published JSON Schema's top-level properties,
// which a test in this package enforces. repositories is the one deliberate
// difference: it is listed here so the linter can emit a specific diagnostic
// explaining why it is unsupported, rather than the generic unknown-field one.
func knownPolicyFields() map[string]bool {
	return map[string]bool{
		"issuer":          true,
		"subject":         true,
		"subject_pattern": true,
		"claim_pattern":   true,
		"audience":        true,
		"github":          true,
		"repositories":    true,
		"permissions":     true,
	}
}

func lintPolicyShape(doc *yaml.Node) []PolicyDiagnostic {
	known := knownPolicyFields()
	seen := make(map[string]*yaml.Node)
	diagnostics := make([]PolicyDiagnostic, 0)
	for i := 0; i+1 < len(doc.Content); i += 2 {
		key := doc.Content[i]
		name := key.Value
		if !known[name] {
			diagnostics = append(diagnostics, PolicyDiagnostic{
				Severity: "error",
				Code:     DiagnosticUnknownField,
				Message:  fmt.Sprintf("unknown trust policy field %q", name),
				Path:     "$.",
				Line:     key.Line,
				Column:   key.Column,
			})
		}
		seen[name] = key
	}
	if _, ok := seen["subject"]; ok {
		if key := seen["subject_pattern"]; key != nil {
			diagnostics = append(diagnostics, PolicyDiagnostic{
				Severity: "error",
				Code:     DiagnosticSubjectConflict,
				Message:  "subject and subject_pattern are mutually exclusive",
				Path:     "$.subject_pattern",
				Line:     key.Line,
				Column:   key.Column,
			})
		}
	}
	if repos := seen["repositories"]; repos != nil {
		diagnostics = append(diagnostics, PolicyDiagnostic{
			Severity: "error",
			Code:     DiagnosticRepositoriesUnsupported,
			Message:  "repositories is unsupported while organization-level scopes are disabled; use an exact repository scope and github.target binding",
			Path:     "$.repositories",
			Line:     repos.Line,
			Column:   repos.Column,
		})
	}
	return diagnostics
}
