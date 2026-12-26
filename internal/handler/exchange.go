// Package handler implements HTTP handlers for the github-sts service.
package handler

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/depthmark/github-sts/internal/audit"
	"github.com/depthmark/github-sts/internal/bundle"
	"github.com/depthmark/github-sts/internal/github"
	"github.com/depthmark/github-sts/internal/help"
	"github.com/depthmark/github-sts/internal/jti"
	"github.com/depthmark/github-sts/internal/metrics"
	"github.com/depthmark/github-sts/internal/oidc"
	"github.com/depthmark/github-sts/internal/policy"
	ststracing "github.com/depthmark/github-sts/internal/tracing"
)

// maxRequestBodyBytes limits POST request body size to 1 MB.
const maxRequestBodyBytes = 1 << 20

// ExchangeTimeout is when an exchange stops waiting for its dependencies and
// answers. The server drops a connection it has not answered after its write
// timeout: the caller would then lose a token already minted and audited as a
// success, and its retry would be a replay. The gap leaves time to give the
// OIDC token back and to send the answer.
const ExchangeTimeout = 25 * time.Second

// safeFieldPattern restricts scope/identity/app to safe characters to
// prevent Prometheus label cardinality abuse.
var safeFieldPattern = regexp.MustCompile(`^[a-zA-Z0-9._/\-]+$`)

// ExchangeRequest represents parsed exchange parameters.
type ExchangeRequest struct {
	Scope    string `json:"scope"`
	Identity string `json:"identity"`
	AppName  string `json:"app"`

	// Permissions optionally narrows the token below what the trust policy
	// allows. nil means "everything the policy grants", which is what every
	// caller got before narrowing existed. A non-nil value must be a subset
	// of the policy's permissions at levels at or below it; anything else is
	// an escalation attempt and is rejected. See policy.NarrowPermissions.
	Permissions map[string]string `json:"permissions,omitempty"`
}

// ExchangeResponse is returned on successful token exchange.
//
// ExpiresIn is the token's remaining lifetime in seconds, named and shaped
// after RFC 8693 / RFC 6749 so a caller can schedule its own refresh instead
// of hardcoding GitHub's current one-hour default. It is measured from the
// expiry GitHub returned, at the moment the broker writes the response, and
// rounded down so it never over-promises. The field is omitted — never sent
// as a guess — when GitHub gave no usable expiry (see github.MintedToken);
// callers must handle its absence by falling back to their own heuristic.
//
// Permissions reports the grant GitHub actually attached to the token, read
// back from the create-token response, not the trust policy's ceiling and
// not the caller's request. It can legitimately differ from both: GitHub
// adds metadata:read implicitly, and a narrowed request reports the narrowed
// set. Callers wanting to know what they are allowed to ask for should read
// the trust policy, not this field.
type ExchangeResponse struct {
	Token       string            `json:"token"`
	ExpiresIn   int64             `json:"expires_in,omitempty"`
	Scope       string            `json:"scope"`
	App         string            `json:"app"`
	Identity    string            `json:"identity"`
	Permissions map[string]string `json:"permissions"`
}

// expiresIn converts an absolute token expiry into the RFC 6749 expires_in
// lifetime: whole seconds remaining, rounded down, and 0 (which
// ExchangeResponse omits) for an unknown or already-elapsed expiry.
func expiresIn(expiresAt, now time.Time) int64 {
	if expiresAt.IsZero() {
		return 0
	}
	remaining := int64(expiresAt.Sub(now) / time.Second)
	if remaining < 0 {
		return 0
	}
	return remaining
}

// ErrorResponse is returned on exchange errors.
//
// Error stays deliberately generic ("forbidden", "upstream error") so
// attackers cannot probe the validator. Code is a stable, coarse category
// safe to surface to callers — operators use it to tell apart "fix the
// workflow" from "fix the policy" failures without log access. TraceID is
// the per-request identifier also emitted in audit/server logs; give it to
// ops to find the matching log line, which carries the full reason. Help
// says what to do about Code, in the languages the request's
// Accept-Language picked; it is fixed per code, so it is as generic as Code.
type ErrorResponse struct {
	Error   string    `json:"error"`
	Code    string    `json:"code,omitempty"`
	TraceID string    `json:"trace_id,omitempty"`
	Help    help.Text `json:"help,omitempty"`
}

// Error codes returned in ErrorResponse.Code. These are a stable public API —
// do not rename without a major version bump.
const (
	// 400 — request shape rejected before any auth happened.
	CodeBadRequest = "bad_request"

	// 403 — token rejected. Coarse on purpose; the matching trace_id log line
	// carries the precise reason.
	CodeOIDCInvalid           = "oidc_invalid"            // missing/expired/bad-signature/unknown-issuer/missing-kid/malformed
	CodeGitHubIdentityInvalid = "github_identity_invalid" // GitHub identity claims are missing, malformed, or contradictory
	CodeAudienceMismatch      = "audience_mismatch"       // token aud did not match policy.audience
	CodeAppUnknown            = "app_unknown"             // requested ?app= is not configured on the server
	CodeIssuerNotEnabled      = "issuer_not_enabled"      // token issuer is declared but the requested app does not list it
	CodePolicyNotFound        = "policy_not_found"        // no .sts.yaml for this scope/app/identity
	CodeTrustPolicyInvalid    = "trust_policy_invalid"    // policy definition is malformed or structurally unsafe
	CodePolicyDenied          = "policy_denied"           // policy exists but evaluation failed (subject/claim_pattern)
	CodeOrgPolicyDenied       = "org_policy_denied"       // org-rego bundle blocked this request at exchange time

	// 503 — server is up but a dependency is degraded.
	CodeOIDCUnavailable        = "oidc_unavailable"         // the token issuer's keys could not be fetched; retry
	CodeBundleStale            = "bundle_stale"             // bundle hasn't refreshed in time and fail_mode=closed
	CodeBundleUnavailable      = "bundle_unavailable"       // mandatory baseline did not participate
	CodeBundleEvaluationFailed = "bundle_evaluation_failed" // timeout, strict built-in error, or other evaluation fault

	// Other status codes.
	CodeMethodNotAllowed = "method_not_allowed" // 405
	CodeReplay           = "replay_detected"    // 409
	CodeInternal         = "internal_error"     // 500
	CodeUpstream         = "upstream_error"     // 502
)

// contextKey is an unexported type for context keys.
type contextKey string

// TraceIDKey is the context key for the trace ID.
const TraceIDKey contextKey = "trace_id"

// ExchangeHandler orchestrates the token exchange flow.
type ExchangeHandler struct {
	jtiCache                      jti.Cache
	policyLoader                  policy.Loader
	appProviders                  map[string]github.ExchangeApp
	allowedIssuers                []string
	requiredAudience              string
	requireImmutableSubjectClaims bool
	auditLogger                   audit.Logger
	slogger                       *slog.Logger
	trustForwardedHeaders         bool
	bundleManager                 bundle.Manager

	// githubIssuers holds the issuers from oidc.github_issuers by URL, and
	// githubIssuerURLs the same URLs for policy validation.
	githubIssuers    map[string]oidc.GitHubIssuer
	githubIssuerURLs []string

	// validator is the OIDC token validator. Production wires
	// oidc.Validate; tests override to inject synthetic claims so the
	// handler can be driven past OIDC validation without a JWKS server.
	validator func(ctx context.Context, token string, allowedIssuers []string) (oidc.Claims, error)
}

// NewExchangeHandler creates a new ExchangeHandler with all dependencies injected.
// requiredAudience, when non-empty, is enforced on every token before policy
// lookup as a server-wide defense against permissive policy files.
//
// bundleManager is the org-rego guardrail. When Enabled() is true, the
// handler consults it after the YAML policy match and before the GitHub
// API mint; a deny returns 403 org_policy_denied. Pass bundle.Disabled{}
// when bundle integration is off (default).
func NewExchangeHandler(
	jtiCache jti.Cache,
	policyLoader policy.Loader,
	appProviders map[string]github.ExchangeApp,
	allowedIssuers []string,
	requiredAudience string,
	requireImmutableSubjectClaims bool,
	auditLogger audit.Logger,
	slogger *slog.Logger,
	trustForwardedHeaders bool,
	bundleManager bundle.Manager,
) *ExchangeHandler {
	if bundleManager == nil {
		bundleManager = bundle.Disabled{}
	}
	return &ExchangeHandler{
		jtiCache:                      jtiCache,
		policyLoader:                  policyLoader,
		appProviders:                  appProviders,
		allowedIssuers:                allowedIssuers,
		requiredAudience:              requiredAudience,
		requireImmutableSubjectClaims: requireImmutableSubjectClaims,
		auditLogger:                   auditLogger,
		slogger:                       slogger,
		trustForwardedHeaders:         trustForwardedHeaders,
		bundleManager:                 bundleManager,
		validator:                     oidc.Validate,
	}
}

// SetGitHubIssuers installs the issuers from oidc.github_issuers. Set once at
// startup, before the handler serves a request.
func (h *ExchangeHandler) SetGitHubIssuers(issuers []oidc.GitHubIssuer) {
	h.githubIssuers = make(map[string]oidc.GitHubIssuer, len(issuers))
	h.githubIssuerURLs = make([]string, 0, len(issuers))
	for _, issuer := range issuers {
		h.githubIssuers[issuer.Issuer] = issuer
		h.githubIssuerURLs = append(h.githubIssuerURLs, issuer.Issuer)
	}
}

// ServeHTTP handles the token exchange request.
func (h *ExchangeHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	requestCtx, cancel := context.WithDeadline(r.Context(), start.Add(ExchangeTimeout))
	defer cancel()

	traceID := traceIDFromContext(r)

	// Only GET and POST are allowed. RFC 9110 requires a 405 to name the
	// methods that are.
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeError(w, r, http.StatusMethodNotAllowed, ErrorResponse{Error: "method not allowed", Code: CodeMethodNotAllowed, TraceID: traceID})
		return
	}

	// Parse request parameters.
	req, err := parseExchangeRequest(r)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, ErrorResponse{Error: err.Error(), Code: CodeBadRequest, TraceID: traceID})
		return
	}

	// Validate required fields.
	if req.Scope == "" || req.Identity == "" {
		writeError(w, r, http.StatusBadRequest, ErrorResponse{Error: "scope and identity are required", Code: CodeBadRequest, TraceID: traceID})
		return
	}

	// Validate field characters and length to prevent metrics cardinality abuse.
	if err := validateField("scope", req.Scope, 200); err != nil {
		writeError(w, r, http.StatusBadRequest, ErrorResponse{Error: err.Error(), Code: CodeBadRequest, TraceID: traceID})
		return
	}
	if err := validateField("identity", req.Identity, 100); err != nil {
		writeError(w, r, http.StatusBadRequest, ErrorResponse{Error: err.Error(), Code: CodeBadRequest, TraceID: traceID})
		return
	}
	if !policy.ValidIdentity(req.Identity) {
		writeError(w, r, http.StatusBadRequest, ErrorResponse{Error: `identity must not contain an empty, "." or ".." path segment`, Code: CodeBadRequest, TraceID: traceID})
		return
	}
	if req.AppName != "" {
		if err := validateField("app", req.AppName, 100); err != nil {
			writeError(w, r, http.StatusBadRequest, ErrorResponse{Error: err.Error(), Code: CodeBadRequest, TraceID: traceID})
			return
		}
	}
	// The GET form already screened these in parsePermissionParams; a POST
	// body reaches the map directly, so guard it here too.
	for name, level := range req.Permissions {
		if err := validateField("permission name", name, 64); err != nil {
			writeError(w, r, http.StatusBadRequest, ErrorResponse{Error: err.Error(), Code: CodeBadRequest, TraceID: traceID})
			return
		}
		if err := validateField("permission level", level, 16); err != nil {
			writeError(w, r, http.StatusBadRequest, ErrorResponse{Error: err.Error(), Code: CodeBadRequest, TraceID: traceID})
			return
		}
	}
	targetScope, err := github.ParseRepositoryScope(req.Scope)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, ErrorResponse{Error: err.Error(), Code: CodeBadRequest, TraceID: traceID})
		return
	}

	// Build base audit event.
	bundleEnforcement := bundle.EnforcementOptional
	if h.bundleManager != nil {
		bundleEnforcement = h.bundleManager.Enforcement()
	}
	event := audit.Event{
		TraceID:           traceID,
		Scope:             req.Scope,
		Identity:          req.Identity,
		UserAgent:         audit.TruncateUserAgent(r.UserAgent(), 100),
		RemoteIP:          remoteIP(r, h.trustForwardedHeaders),
		BundleEnforcement: bundleEnforcement,
		// Recorded here, not after narrowing succeeds: a request that is
		// rejected for asking too much is exactly the one an investigator
		// most wants to see the ask for.
		RequestedPermissions: req.Permissions,
	}
	defer annotateExchangeSpan(requestCtx, &event)

	// Step 1: Extract and validate OIDC token.
	bearer := extractBearer(r)
	if bearer == "" {
		event.Result = audit.ResultOIDCInvalid
		event.ErrorReason = "missing or invalid authorization header"
		event.DurationMS = msSince(start)
		h.emitResult(event, req, start)
		writeError(w, r, http.StatusForbidden, ErrorResponse{Error: "forbidden", Code: CodeOIDCInvalid, TraceID: traceID})
		return
	}

	validate := h.validator
	if validate == nil {
		validate = oidc.Validate
	}
	oidcCtx, oidcSpan := startStage(requestCtx, "sts.oidc.validate")
	claims, err := validate(oidcCtx, bearer, h.allowedIssuers)
	switch {
	case errors.Is(err, oidc.ErrIssuerUnavailable):
		endStage(oidcSpan, "", "oidc_issuer_unavailable")
	case err != nil:
		endStage(oidcSpan, "invalid", "")
	default:
		endStage(oidcSpan, "success", "")
	}
	// The token was never judged, so the caller has nothing to fix: tell it
	// to retry. Rejected before the JTI is reserved, so the same token works.
	if errors.Is(err, oidc.ErrIssuerUnavailable) {
		event.Result = audit.ResultOIDCUnavailable
		event.ErrorReason = fmt.Sprintf("oidc issuer unavailable: %v", err)
		event.DurationMS = msSince(start)
		h.emitResult(event, req, start)
		if h.slogger != nil {
			h.slogger.Error("oidc issuer unavailable",
				"trace_id", traceID,
				"scope", req.Scope,
				"identity", req.Identity,
				"error", err,
			)
		}
		w.Header().Set("Retry-After", "30")
		writeError(w, r, http.StatusServiceUnavailable, ErrorResponse{Error: "service unavailable", Code: CodeOIDCUnavailable, TraceID: traceID})
		return
	}
	if err != nil {
		event.Issuer = claimString(claims, "iss")
		event.Subject = claimString(claims, "sub")
		event.Result = audit.ResultOIDCInvalid
		event.ErrorReason = fmt.Sprintf("oidc validation failed: %v", err)
		event.DurationMS = msSince(start)
		h.emitResult(event, req, start)
		if h.slogger != nil {
			h.slogger.Warn("oidc validation failed",
				"trace_id", traceID,
				"scope", req.Scope,
				"identity", req.Identity,
				"issuer", claimString(claims, "iss"),
				"error", err,
			)
		}
		writeError(w, r, http.StatusForbidden, ErrorResponse{Error: "forbidden", Code: CodeOIDCInvalid, TraceID: traceID})
		return
	}

	event.Issuer = claimString(claims, "iss")
	event.Subject = claimString(claims, "sub")
	declaredIssuer, issuerDeclared := h.githubIssuers[event.Issuer]
	immutableSubjectRequired := h.requireImmutableSubjectClaims || issuerDeclared
	if event.Issuer == oidc.GitHubActionsIssuer || issuerDeclared {
		event.ImmutableSubjectRequired = &immutableSubjectRequired
	}

	// GitHub repository identity is a broker-level security contract. It is
	// validated before audience, JTI, app, or target policy work so malformed
	// identity cannot consume state or probe target configuration. The issuer
	// alone selects the rules, so ?app= cannot pick weaker ones.
	var sourceIdentity *oidc.GitHubIdentity
	if issuerDeclared {
		sourceIdentity, err = oidc.ParseDeclaredGitHubIdentity(claims, declaredIssuer)
	} else {
		sourceIdentity, err = oidc.ParseGitHubIdentity(claims, h.requireImmutableSubjectClaims)
	}
	if err != nil {
		reason := "github_identity_invalid"
		var identityErr *oidc.GitHubIdentityError
		if errors.As(err, &identityErr) {
			reason = string(identityErr.Reason)
		}
		metrics.OIDCValidationErrors.WithLabelValues(event.Issuer, reason).Inc()
		event.Result = audit.ResultOIDCInvalid
		event.ErrorReason = err.Error()
		event.DurationMS = msSince(start)
		h.emitResult(event, req, start)
		if h.slogger != nil {
			h.slogger.Warn("GitHub identity validation failed",
				"trace_id", traceID,
				"scope", req.Scope,
				"identity", req.Identity,
				"issuer", event.Issuer,
				"reason", reason,
			)
		}
		writeError(w, r, http.StatusForbidden, ErrorResponse{Error: "forbidden", Code: CodeGitHubIdentityInvalid, TraceID: traceID})
		return
	}
	if sourceIdentity != nil {
		immutable := sourceIdentity.ImmutableSubject
		event.SourceRepositoryOwner = sourceIdentity.RepositoryOwner
		event.SourceRepositoryOwnerID = sourceIdentity.RepositoryOwnerID
		event.SourceRepository = sourceIdentity.Repository
		event.SourceRepositoryID = sourceIdentity.RepositoryID
		event.ImmutableSubject = &immutable
	}

	// Server-wide required audience: enforced before JTI reservation so a
	// token minted for the wrong relying party cannot burn a replay slot or
	// reach policy lookup. Acts as defense-in-depth on top of the per-policy
	// audience check below.
	if h.requiredAudience != "" && !audienceMatches(claims, h.requiredAudience) {
		event.Result = audit.ResultPolicyDenied
		event.ErrorReason = "audience mismatch (server required_audience)"
		event.DurationMS = msSince(start)
		h.emitResult(event, req, start)
		if h.slogger != nil {
			h.slogger.Warn("audience mismatch (server required_audience)",
				"trace_id", traceID,
				"scope", req.Scope,
				"identity", req.Identity,
				"expected_audience", h.requiredAudience,
			)
		}
		writeError(w, r, http.StatusForbidden, ErrorResponse{Error: "forbidden", Code: CodeAudienceMismatch, TraceID: traceID})
		return
	}

	// Step 2: JTI replay prevention (atomic reserve).
	jtiValue := claimString(claims, "jti")
	if jtiValue == "" {
		jtiValue = fmt.Sprintf("%x", sha256.Sum256([]byte(bearer)))
	}
	event.JTI = audit.TruncateJTI(jtiValue, 50)

	expTime := claimExpiry(claims)
	jtiCtx, jtiSpan := startStage(requestCtx, "sts.jti.reserve")
	isNew, err := h.jtiCache.Reserve(jtiCtx, jtiValue, expTime)
	switch {
	case err != nil:
		endStage(jtiSpan, "", "jti_cache_error")
	case !isNew:
		endStage(jtiSpan, "replayed", "")
	default:
		endStage(jtiSpan, "reserved", "")
	}
	if err != nil {
		event.Result = audit.ResultCacheError
		event.ErrorReason = fmt.Sprintf("jti cache error: %v", err)
		event.DurationMS = msSince(start)
		h.emitResult(event, req, start)
		if h.slogger != nil {
			h.slogger.Error("jti cache reserve failed",
				"trace_id", traceID,
				"scope", req.Scope,
				"identity", req.Identity,
				"error", err,
			)
		}
		writeError(w, r, http.StatusInternalServerError, ErrorResponse{Error: "internal error", Code: CodeInternal, TraceID: traceID})
		return
	}
	if !isNew {
		event.Result = audit.ResultJTIReplay
		event.ErrorReason = "token already used"
		event.DurationMS = msSince(start)
		h.emitResult(event, req, start)
		writeError(w, r, http.StatusConflict, ErrorResponse{Error: "token replay detected", Code: CodeReplay, TraceID: traceID})
		return
	}

	// JTI is now reserved. Only a 5xx releases it, so the client can retry
	// with the same OIDC token. A refusal keeps it: otherwise one token could
	// ask for identity after identity, each a read on the App's GitHub quota
	// (ADR 0024).
	//
	// The exchange also outlives a caller that hangs up: its cancelled GitHub
	// call would look like a 5xx and give the token back. WithoutCancel drops
	// the deadline too, so it is set again.
	requestCtx, cancel = context.WithDeadline(context.WithoutCancel(requestCtx), start.Add(ExchangeTimeout))
	defer cancel()
	answer := &statusRecorder{ResponseWriter: w}
	w = answer
	defer func() {
		if answer.status >= http.StatusInternalServerError {
			releaseCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := h.jtiCache.Release(releaseCtx, jtiValue); err != nil {
				if h.slogger != nil {
					h.slogger.Error("jti release failed",
						"trace_id", traceID,
						"jti", event.JTI,
						"error", err,
					)
				}
			}
		}
	}()

	// Step 3: Resolve app.
	appName, provider, err := h.resolveApp(req.AppName)
	if err != nil {
		event.AppName = req.AppName
		event.Result = audit.ResultUnknownError
		event.ErrorReason = fmt.Sprintf("app resolution failed: %v", err)
		event.DurationMS = msSince(start)
		h.emitResult(event, req, start)
		if h.slogger != nil {
			h.slogger.Error("app resolution failed",
				"trace_id", traceID,
				"scope", req.Scope,
				"requested_app", req.AppName,
				"identity", req.Identity,
				"error", err,
			)
		}
		status := http.StatusForbidden
		code := CodeAppUnknown
		msg := "forbidden"
		if strings.Contains(err.Error(), "misconfiguration") {
			status = http.StatusInternalServerError
			code = CodeInternal
			msg = "internal error"
		}
		writeError(w, r, status, ErrorResponse{Error: msg, Code: code, TraceID: traceID})
		return
	}
	event.AppName = appName

	// A declared issuer reaches only the Apps that list it, whatever the policy
	// or the Rego bundle would say. Denied before any GitHub call.
	if issuerDeclared && !declaredIssuer.EnabledFor(appName) {
		event.Result = audit.ResultPolicyDenied
		event.ErrorReason = fmt.Sprintf("issuer %q is not enabled for app %q", event.Issuer, appName)
		event.DurationMS = msSince(start)
		h.emitResult(event, req, start)
		if h.slogger != nil {
			h.slogger.Warn("issuer not enabled for app",
				"trace_id", traceID,
				"scope", req.Scope,
				"app", appName,
				"identity", req.Identity,
				"issuer", event.Issuer,
			)
		}
		writeError(w, r, http.StatusForbidden, ErrorResponse{Error: "forbidden", Code: CodeIssuerNotEnabled, TraceID: traceID})
		return
	}

	// Resolve the caller-supplied target through the selected App before policy
	// lookup. Names select the GitHub resource; immutable IDs authorize it.
	targetCtx, targetSpan := startStage(requestCtx, "github.target.resolve",
		ststracing.GitHubOperationAttributes(appName, "", "resolve_target", "")...)
	targetIdentity, err := provider.ResolveTarget(targetCtx, targetScope)
	if err != nil {
		if errors.Is(err, github.ErrTargetScopeNotCanonical) {
			endStage(targetSpan, "noncanonical", "")
		} else {
			endStage(targetSpan, "", "github_target_resolution_failed")
		}
	} else {
		endStage(targetSpan, "success", "")
	}
	if err != nil {
		event.Result = audit.ResultGitHubError
		event.ErrorReason = fmt.Sprintf("target resolution failed: %v", err)
		event.DurationMS = msSince(start)
		h.emitResult(event, req, start)
		if h.slogger != nil {
			h.slogger.Warn("target resolution failed",
				"trace_id", traceID,
				"scope", req.Scope,
				"app", appName,
				"identity", req.Identity,
				"error", err,
				"hint", classifyUpstreamError(err),
			)
		}
		if errors.Is(err, github.ErrTargetScopeNotCanonical) {
			writeError(w, r, http.StatusBadRequest, ErrorResponse{Error: "target scope is not canonical", Code: CodeBadRequest, TraceID: traceID})
			return
		}
		writeUpstreamError(w, r, err, traceID)
		return
	}
	event.TargetRepositoryOwner = targetIdentity.Owner
	event.TargetRepositoryOwnerID = targetIdentity.OwnerID
	event.TargetRepository = targetIdentity.Scope
	event.TargetRepositoryID = targetIdentity.RepositoryID

	// Step 4: Load and evaluate policy.
	policyCtx, policySpan := startStage(requestCtx, "sts.policy.load",
		ststracing.GitHubOperationAttributes(appName, "", "fetch_policy", "")...)
	pol, err := h.policyLoader.Load(policyCtx, policy.LoadRequest{
		Scope:              targetIdentity.Scope,
		TargetOwnerID:      targetIdentity.OwnerID,
		TargetRepositoryID: targetIdentity.RepositoryID,
		AppName:            appName,
		Identity:           req.Identity,
	})
	if err != nil {
		var validationErr *policy.ValidationError
		if errors.As(err, &validationErr) {
			endStage(policySpan, "invalid", "")
		} else {
			endStage(policySpan, "", "policy_load_failed")
		}
	} else if pol == nil {
		endStage(policySpan, "not_found", "")
	} else {
		endStage(policySpan, "success", "")
	}
	if err != nil {
		var validationErr *policy.ValidationError
		if errors.As(err, &validationErr) {
			event.Result = audit.ResultPolicyInvalid
			event.ErrorReason = err.Error()
			event.DurationMS = msSince(start)
			h.emitResult(event, req, start)
			if h.slogger != nil {
				h.slogger.Warn("trust policy invalid", "trace_id", traceID, "scope", req.Scope, "app", appName, "identity", req.Identity, "error", err)
			}
			writeError(w, r, http.StatusForbidden, ErrorResponse{Error: "forbidden", Code: CodeTrustPolicyInvalid, TraceID: traceID})
			return
		}
		event.Result = audit.ResultGitHubError
		event.ErrorReason = fmt.Sprintf("policy load error: %v", err)
		event.DurationMS = msSince(start)
		h.emitResult(event, req, start)
		if h.slogger != nil {
			h.slogger.Error("policy load failed",
				"trace_id", traceID,
				"scope", req.Scope,
				"app", appName,
				"identity", req.Identity,
				"error", err,
				"hint", classifyUpstreamError(err),
			)
		}
		writeUpstreamError(w, r, err, traceID)
		return
	}
	if pol == nil {
		event.Result = audit.ResultNotFound
		event.ErrorReason = "policy not found"
		event.DurationMS = msSince(start)
		h.emitResult(event, req, start)
		if h.slogger != nil {
			h.slogger.Warn("policy not found",
				"trace_id", traceID,
				"scope", req.Scope,
				"app", appName,
				"identity", req.Identity,
			)
		}
		writeError(w, r, http.StatusForbidden, ErrorResponse{Error: "forbidden", Code: CodePolicyNotFound, TraceID: traceID})
		return
	}
	_, policyValidationSpan := startStage(requestCtx, "sts.policy.validate")
	policyValidationErr := pol.Validate(h.githubIssuerURLs...)
	if policyValidationErr != nil {
		endStage(policyValidationSpan, "invalid", "")
	} else {
		endStage(policyValidationSpan, "valid", "")
	}
	if err := policyValidationErr; err != nil {
		event.Result = audit.ResultPolicyInvalid
		event.ErrorReason = err.Error()
		event.DurationMS = msSince(start)
		h.emitResult(event, req, start)
		if h.slogger != nil {
			h.slogger.Warn("trust policy invalid", "trace_id", traceID, "scope", req.Scope, "app", appName, "identity", req.Identity, "error", err)
		}
		writeError(w, r, http.StatusForbidden, ErrorResponse{Error: "forbidden", Code: CodeTrustPolicyInvalid, TraceID: traceID})
		return
	}
	// Recorded as soon as the policy is known to be well-formed, so every
	// denial from here on shows the ceiling the request was judged against,
	// and names the exact policy file that set it.
	event.PolicyPermissions = pol.Permissions
	provenance := pol.Provenance()
	event.PolicyRepository = provenance.Repository
	event.PolicyPath = provenance.Path
	event.PolicyBlobSHA = provenance.BlobSHA
	event.PolicySource = provenance.Source()

	// Per-policy audience validation. Audience is mandatory in the policy
	// schema (see policy.Validate), so an empty value here means a policy
	// loaded through a non-validating path — fail closed.
	if pol.Audience == "" || !audienceMatches(claims, pol.Audience) {
		event.Result = audit.ResultPolicyDenied
		if pol.Audience == "" {
			event.ErrorReason = "policy missing audience"
		} else {
			event.ErrorReason = "audience mismatch"
		}
		event.DurationMS = msSince(start)
		h.emitResult(event, req, start)
		if h.slogger != nil {
			h.slogger.Warn("audience check failed",
				"trace_id", traceID,
				"scope", req.Scope,
				"identity", req.Identity,
				"expected_audience", pol.Audience,
				"reason", event.ErrorReason,
			)
		}
		writeError(w, r, http.StatusForbidden, ErrorResponse{Error: "forbidden", Code: CodeAudienceMismatch, TraceID: traceID})
		return
	}

	// Policy evaluation.
	_, policyEvalSpan := startStage(requestCtx, "sts.policy.evaluate")
	evalResult := pol.Evaluate(claims)
	if evalResult.Allowed {
		endStage(policyEvalSpan, "allowed", "")
	} else {
		endStage(policyEvalSpan, "denied", "")
	}
	if !evalResult.Allowed {
		event.Result = audit.ResultPolicyDenied
		event.ErrorReason = evalResult.Reason
		event.DurationMS = msSince(start)
		h.emitResult(event, req, start)
		h.slogger.Warn("policy denied",
			"trace_id", traceID,
			"scope", req.Scope,
			"identity", req.Identity,
			"issuer", event.Issuer,
			"subject", event.Subject,
			"reason", evalResult.Reason,
		)
		writeError(w, r, http.StatusForbidden, ErrorResponse{Error: "forbidden", Code: CodePolicyDenied, TraceID: traceID})
		return
	}
	if sourceIdentity != nil {
		_, relationshipSpan := startStage(requestCtx, "sts.policy.relationship")
		relationship := pol.EvaluateGitHubRelationship(
			policy.GitHubRepository{
				OwnerID:      policy.GitHubID(sourceIdentity.RepositoryOwnerID),
				RepositoryID: policy.GitHubID(sourceIdentity.RepositoryID),
			},
			policy.GitHubRepository{
				OwnerID:      policy.GitHubID(targetIdentity.OwnerID),
				RepositoryID: policy.GitHubID(targetIdentity.RepositoryID),
			},
			h.githubIssuerURLs...,
		)
		if relationship.Allowed {
			endStage(relationshipSpan, "allowed", "")
		} else {
			endStage(relationshipSpan, "denied", "")
		}
		if !relationship.Allowed {
			event.Result = audit.ResultPolicyDenied
			event.ErrorReason = relationship.Reason
			event.DurationMS = msSince(start)
			h.emitResult(event, req, start)
			if h.slogger != nil {
				h.slogger.Warn("source-to-target relationship denied", "trace_id", traceID, "scope", req.Scope, "identity", req.Identity, "reason", relationship.Reason)
			}
			writeError(w, r, http.StatusForbidden, ErrorResponse{Error: "forbidden", Code: CodePolicyDenied, TraceID: traceID})
			return
		}
	}

	// Narrow the policy's permissions to what the caller actually asked for.
	// This runs after every authorization check, not before: narrowing is a
	// reduction applied to an already-granted set, never part of deciding
	// whether the exchange is allowed. A rejection here is the caller's
	// request being malformed or over-reaching, so it is a 400, not a 403 —
	// the identity was fine, the ask was not.
	_, narrowingSpan := startStage(requestCtx, "sts.permissions.narrow")
	effectivePermissions, err := policy.NarrowPermissions(pol.Permissions, req.Permissions)
	if err != nil {
		endStage(narrowingSpan, "rejected", "")
	} else {
		endStage(narrowingSpan, "accepted", "")
	}
	if err != nil {
		event.Result = audit.ResultPolicyDenied
		event.ErrorReason = fmt.Sprintf("permission narrowing rejected: %v", err)
		event.DurationMS = msSince(start)
		h.emitResult(event, req, start)
		if h.slogger != nil {
			h.slogger.Warn("permission narrowing rejected",
				"trace_id", traceID,
				"scope", req.Scope,
				"identity", req.Identity,
				"requested_permissions", req.Permissions,
				"reason", err.Error(),
			)
		}
		// Deliberately generic: the detail names permissions the policy does
		// or does not grant, which would let a caller map out a policy it
		// cannot read. Operators get the full reason from the audit log via
		// trace_id, the same contract as every other denial here.
		writeError(w, r, http.StatusBadRequest, ErrorResponse{Error: "requested permissions are not permitted by the trust policy", Code: CodeBadRequest, TraceID: traceID})
		return
	}
	// Repository scopes always mint for the one resolved immutable target.
	repositories := []string{targetIdentity.Repository}
	repositoryIDs := []string{targetIdentity.RepositoryID}

	// Step 4.5: Org-rego bundle guardrail. Composes with the YAML policy
	// (deny wins, both must allow). The bundle digest is recorded in
	// the audit event whether the call allowed or denied — it's the
	// fingerprint that proves which bundle gated which decision. A
	// deny here returns 403 org_policy_denied and never reaches the
	// mint call. An engine error fails closed (also 403, not 500) so
	// a Rego compile bug or context cancellation can't accidentally
	// produce an allow.
	if h.bundleManager.Enabled() {
		input := bundle.Input{
			Mode: bundle.ModeExchange,
			Request: bundle.InputRequest{
				Scope: req.Scope, App: appName, Identity: req.Identity,
			},
			YAMLPolicy:     bundle.FromPolicy(pol),
			Claims:         claims,
			SourceIdentity: bundleSourceIdentity(sourceIdentity, immutableSubjectRequired),
			TargetIdentity: bundleTargetIdentity(targetIdentity),
			Requested: &bundle.InputRequested{
				// The narrowed set, not the policy ceiling. Enterprise Rego
				// gates on input.requested.permissions being *within* its
				// ceilings, so narrowing can only make a decision more
				// permissive; input.yaml_policy.permissions still carries the
				// full ceiling for rules that need it.
				Permissions:      effectivePermissions,
				Repositories:     repositories,
				RepositoryIDs:    repositoryIDs,
				OrganizationWide: false,
			},
		}
		bundleCtx, bundleSpan := startStage(requestCtx, "sts.bundle.evaluate")
		decision, evalErr := h.bundleManager.Eval(bundleCtx, input)
		// A rule can read its own cut-off http.send as a reason to deny. That
		// is not a decision, and a 403 would use the OIDC token up.
		if evalErr == nil {
			evalErr = bundleCtx.Err()
		}
		if evalErr != nil {
			endStage(bundleSpan, "", "bundle_evaluation_failed")
		} else if decision.Allow {
			endStage(bundleSpan, "allowed", "")
		} else {
			endStage(bundleSpan, "denied", "")
		}
		if evalErr != nil {
			if decision.SnapshotDigest != "" {
				event.BundleDigest = decision.SnapshotDigest
			} else if decision.EvaluatedDigest != "" {
				event.BundleDigest = decision.EvaluatedDigest
			}
			event.BundleDecisions = audit.FromBundleDecision(decision)
			// Bundle staleness (fail_mode=closed + age > max_staleness)
			// surfaces as 503 bundle_stale, not 403 — this is a server-
			// side dependency degradation, not a policy decision. Clients
			// (and especially github-sts-action) should back off + retry,
			// not surface the request as a hard authorization failure to
			// end users.
			metrics.OrgDecisionTotal.WithLabelValues(appName, "all", "error").Inc()
			code := CodeBundleEvaluationFailed
			result := audit.ResultBundleEvaluationFailed
			reason := "bundle evaluation failed"
			logMessage := "bundle evaluation failed (failing closed)"
			retryAfter := "1"
			switch {
			case errors.Is(evalErr, bundle.ErrBundleStale):
				code = CodeBundleStale
				result = audit.ResultBundleStale
				reason = "bundle stale (no successful refresh within max_staleness)"
				logMessage = "bundle stale: refusing exchange (fail_mode=closed)"
				retryAfter = "60"
			case errors.Is(evalErr, bundle.ErrBundleUnavailable), errors.Is(evalErr, bundle.ErrDisabled):
				code = CodeBundleUnavailable
				result = audit.ResultBundleUnavailable
				reason = "mandatory bundle unavailable"
				logMessage = "mandatory bundle unavailable (failing closed)"
				retryAfter = "60"
			}
			event.Result = result
			event.ErrorReason = fmt.Sprintf("%s: %v", reason, evalErr)
			event.OrgDecision = &audit.OrgDecision{
				Applicable: decision.Applicable,
				Evaluated:  decision.Evaluated,
				Allow:      false,
				Reasons:    []string{reason},
			}
			event.DurationMS = msSince(start)
			h.emitResult(event, req, start)
			h.slogger.Error(logMessage,
				"trace_id", traceID,
				"scope", req.Scope,
				"app", appName,
				"identity", req.Identity,
				"bundle_digest", event.BundleDigest,
				"error", evalErr,
			)
			w.Header().Set("Retry-After", retryAfter)
			writeError(w, r, http.StatusServiceUnavailable, ErrorResponse{Error: "service unavailable", Code: code, TraceID: traceID})
			return
		}
		if decision.EvaluatedDigest != "" {
			event.BundleDigest = decision.EvaluatedDigest
		}
		event.OrgDecision = &audit.OrgDecision{
			Applicable: decision.Applicable,
			Evaluated:  decision.Evaluated,
			Allow:      decision.Allow,
			Reasons:    decision.Reasons,
		}
		event.BundleDecisions = audit.FromBundleDecision(decision)
		if !decision.Allow {
			metrics.OrgDecisionTotal.WithLabelValues(appName, "all", "deny").Inc()
			event.Result = audit.ResultOrgPolicyDenied
			event.ErrorReason = fmt.Sprintf("org policy denied: %v", decision.Reasons)
			event.DurationMS = msSince(start)
			h.emitResult(event, req, start)
			h.slogger.Warn("org policy denied",
				"trace_id", traceID,
				"scope", req.Scope,
				"app", appName,
				"identity", req.Identity,
				"bundle_digest", event.BundleDigest,
				"reasons", decision.Reasons,
			)
			writeError(w, r, http.StatusForbidden, ErrorResponse{Error: "forbidden", Code: CodeOrgPolicyDenied, TraceID: traceID})
			return
		}
		if decision.Evaluated {
			metrics.OrgDecisionTotal.WithLabelValues(appName, "all", "allow").Inc()
		} else {
			metrics.OrgDecisionTotal.WithLabelValues(appName, "all", "not_evaluated").Inc()
		}
	}

	tokenCtx, tokenSpan := startStage(requestCtx, "sts.token.issue",
		ststracing.GitHubOperationAttributes(appName, "", "create_token", "exchange")...)
	minted, instance, err := provider.GetInstallationTokenForTarget(tokenCtx, targetIdentity, github.PermissionRequest{
		Ceiling:   pol.Permissions,
		Effective: effectivePermissions,
	}, traceID)
	if err != nil {
		endStage(tokenSpan, "", "github_token_issuance_failed")
	} else {
		tokenSpan.SetAttributes(ststracing.GitHubOperationAttributes(appName, instance, "create_token", "exchange")...)
		endStage(tokenSpan, "success", "")
	}
	if err != nil {
		event.Result = audit.ResultGitHubError
		event.ErrorReason = fmt.Sprintf("github token issuance failed: %v", err)
		event.DurationMS = msSince(start)
		h.emitResult(event, req, start)
		h.slogger.Error("github token issuance failed",
			"trace_id", traceID,
			"scope", req.Scope,
			"app", appName,
			"identity", req.Identity,
			"error", err,
			"hint", classifyUpstreamError(err),
		)
		writeUpstreamError(w, r, err, traceID)
		return
	}

	// Success.
	event.Instance = instance
	event.GrantedPermissions = minted.Permissions
	event.InstallationPermissions = minted.InstallationPermissions
	event.Result = audit.ResultSuccess
	event.DurationMS = msSince(start)
	h.emitResult(event, req, start)

	writeJSON(w, http.StatusOK, ExchangeResponse{
		Token:       minted.Token,
		ExpiresIn:   expiresIn(minted.ExpiresAt, time.Now()),
		Scope:       req.Scope,
		App:         appName,
		Identity:    req.Identity,
		Permissions: minted.Permissions,
	})
}

// resolveApp determines which app provider to use.
func (h *ExchangeHandler) resolveApp(requestedApp string) (string, github.ExchangeApp, error) {
	if requestedApp != "" {
		provider, ok := h.appProviders[requestedApp]
		if !ok {
			return "", nil, fmt.Errorf("unknown app %q", requestedApp)
		}
		return requestedApp, provider, nil
	}

	switch len(h.appProviders) {
	case 0:
		return "", nil, fmt.Errorf("no apps configured (misconfiguration)")
	case 1:
		for name, provider := range h.appProviders {
			return name, provider, nil
		}
	}

	return "", nil, fmt.Errorf("app parameter required when multiple apps configured")
}

// emitResult records metrics and audit events.
func (h *ExchangeHandler) emitResult(event audit.Event, req ExchangeRequest, start time.Time) {
	h.auditLogger.Log(event)

	// A series is never removed, so a label names only what this server has
	// verified: the issuer, a configured app, and the scope and identity of a
	// valid trust policy. The audit event above holds what the caller asked for.
	app, scope, identity, issuer := "unknown", "unknown", "unknown", cmp.Or(event.Issuer, "unknown")
	if _, ok := h.appProviders[event.AppName]; ok {
		app = event.AppName
	}
	if event.PolicyPermissions != nil {
		scope, identity = req.Scope, req.Identity
	}

	result := string(event.Result)
	metrics.TokenExchangesTotal.WithLabelValues(
		app, event.Instance, scope, identity, issuer, result,
	).Inc()

	if event.Result == audit.ResultSuccess {
		metrics.TokenExchangeLatency.WithLabelValues(
			app, event.Instance, scope, identity, issuer,
		).Observe(time.Since(start).Seconds())
	}
}

// parseExchangeRequest extracts parameters from GET query or POST JSON body.
func parseExchangeRequest(r *http.Request) (ExchangeRequest, error) {
	if r.Method == http.MethodPost {
		ct := r.Header.Get("Content-Type")
		if ct != "" && !strings.HasPrefix(ct, "application/json") {
			return ExchangeRequest{}, fmt.Errorf("unsupported content type: expected application/json")
		}
		r.Body = http.MaxBytesReader(nil, r.Body, maxRequestBodyBytes)
		var req ExchangeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			return ExchangeRequest{}, fmt.Errorf("invalid JSON body: %w", err)
		}
		return req, nil
	}

	// GET — read from query string.
	query := r.URL.Query()
	permissions, err := parsePermissionParams(query["permission"])
	if err != nil {
		return ExchangeRequest{}, err
	}
	return ExchangeRequest{
		Scope:       query.Get("scope"),
		Identity:    query.Get("identity"),
		AppName:     query.Get("app"),
		Permissions: permissions,
	}, nil
}

// parsePermissionParams decodes repeated `permission=name:level` query
// parameters into the same map shape the POST body carries. It exists so the
// GET form stays usable by clients that only build URLs (client.STSTokenProvider
// among them) rather than forcing every narrowing caller onto POST.
//
// Returns nil for no parameters, which is the "no narrowing" signal. Only
// shape is checked here; whether the request is within the trust policy's
// ceiling is policy.NarrowPermissions' job.
func parsePermissionParams(values []string) (map[string]string, error) {
	if len(values) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(values))
	for _, raw := range values {
		name, level, ok := strings.Cut(raw, ":")
		if !ok {
			return nil, fmt.Errorf("permission must be formatted as name:level")
		}
		// Run both halves through the same guard as every other
		// user-supplied field: these reach Prometheus labels downstream.
		if err := validateField("permission name", name, 64); err != nil {
			return nil, err
		}
		if err := validateField("permission level", level, 16); err != nil {
			return nil, err
		}
		if existing, dup := out[name]; dup && existing != level {
			return nil, fmt.Errorf("permission %q specified twice with different levels", name)
		}
		out[name] = level
	}
	return out, nil
}

// extractBearer extracts the bearer token from the Authorization header.
func extractBearer(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return ""
	}
	return strings.TrimPrefix(auth, "Bearer ")
}

// writeError writes resp with the help text for its code, in the languages
// the request's Accept-Language picks (ADR 0021).
func writeError(w http.ResponseWriter, r *http.Request, status int, resp ErrorResponse) {
	langs := help.Negotiate(r.Header.Get("Accept-Language"))
	resp.Help = help.For(resp.Code, langs)
	if resp.Help != nil {
		setHelpLanguage(w, langs)
	}
	writeJSON(w, status, resp)
}

// setHelpLanguage labels a response that carries help text with its
// languages, and tells caches that Accept-Language chose them.
func setHelpLanguage(w http.ResponseWriter, langs []help.Language) {
	w.Header().Set("Content-Language", help.ContentLanguage(langs))
	w.Header().Add("Vary", "Accept-Language")
}

// statusRecorder remembers the status it sent, which decides whether the
// exchange gives the OIDC token back.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(status int) {
	s.status = status
	s.ResponseWriter.WriteHeader(status)
}

// writeJSON writes a JSON response with the given status code.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// traceIDFromContext extracts the trace ID from the request context.
func traceIDFromContext(r *http.Request) string {
	if v, ok := r.Context().Value(TraceIDKey).(string); ok {
		return v
	}
	return "no-trace"
}

// claimString extracts a string claim from the claims map.
func claimString(claims map[string]any, key string) string {
	if claims == nil {
		return ""
	}
	v, ok := claims[key]
	if !ok {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return s
}

// claimExpiry extracts the exp claim as a time.Time.
func claimExpiry(claims map[string]any) time.Time {
	if claims == nil {
		return time.Now().Add(1 * time.Hour)
	}
	v, ok := claims["exp"]
	if !ok {
		return time.Now().Add(1 * time.Hour)
	}
	switch exp := v.(type) {
	case float64:
		return time.Unix(int64(exp), 0)
	case json.Number:
		if n, err := exp.Int64(); err == nil {
			return time.Unix(n, 0)
		}
	}
	return time.Now().Add(1 * time.Hour)
}

// audienceMatches checks if the token's aud claim matches the expected audience.
func audienceMatches(claims map[string]any, expected string) bool {
	aud, ok := claims["aud"]
	if !ok {
		return false
	}

	switch v := aud.(type) {
	case string:
		return v == expected
	case []any:
		for _, a := range v {
			if s, ok := a.(string); ok && s == expected {
				return true
			}
		}
	}
	return false
}

func bundleSourceIdentity(identity *oidc.GitHubIdentity, required bool) *bundle.InputSourceIdentity {
	if identity == nil {
		return nil
	}
	return &bundle.InputSourceIdentity{
		Version:                  bundle.SourceIdentityVersionV1,
		Issuer:                   identity.Issuer,
		Subject:                  identity.Subject,
		RepositoryOwner:          identity.RepositoryOwner,
		RepositoryOwnerID:        identity.RepositoryOwnerID,
		Repository:               identity.Repository,
		RepositoryID:             identity.RepositoryID,
		ImmutableSubject:         identity.ImmutableSubject,
		ImmutableSubjectRequired: required,
	}
}

func bundleTargetIdentity(identity github.TargetIdentity) *bundle.InputTargetIdentity {
	return &bundle.InputTargetIdentity{
		Version:           bundle.TargetIdentityVersionV1,
		Scope:             identity.Scope,
		RepositoryOwner:   identity.Owner,
		RepositoryOwnerID: identity.OwnerID,
		Repository:        identity.Scope,
		RepositoryID:      identity.RepositoryID,
	}
}

// remoteIP extracts the client IP from the request. X-Forwarded-For is
// only trusted when explicitly enabled via configuration.
func remoteIP(r *http.Request, trustForwarded bool) string {
	if trustForwarded {
		if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
			parts := strings.SplitN(fwd, ",", 2)
			return strings.TrimSpace(parts[0])
		}
	}
	// Strip port from RemoteAddr.
	addr := r.RemoteAddr
	if idx := strings.LastIndex(addr, ":"); idx != -1 {
		return addr[:idx]
	}
	return addr
}

// writeUpstreamError answers a failed GitHub call with 502. When GitHub was
// rate limited, failing or too slow, Retry-After says how long to wait, so a
// client backs off instead of failing the job. The wait describes GitHub's
// health or the App's quota, never a policy or a repository's contents.
func writeUpstreamError(w http.ResponseWriter, r *http.Request, err error, traceID string) {
	var mintErr *github.TokenMintError
	if errors.As(err, &mintErr) && mintErr.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(mintErr.RetryAfter/time.Second)))
	} else if errors.Is(err, context.DeadlineExceeded) {
		w.Header().Set("Retry-After", "10") // as after a GitHub 5xx
	}
	writeError(w, r, http.StatusBadGateway, ErrorResponse{Error: "upstream error", Code: CodeUpstream, TraceID: traceID})
}

// classifyUpstreamError extracts an actionable hint from a GitHub API
// error for structured logging. Operators can search for these hints.
func classifyUpstreamError(err error) string {
	var orgRepoErr *policy.OrgPolicyRepoError
	var accessErr *github.RepositoryAccessError
	msg := err.Error()
	switch {
	case errors.As(err, &orgRepoErr) && errors.As(err, &accessErr):
		return orgPolicyRepoAccessHint(accessErr.RepositorySelection)
	case errors.As(err, &accessErr):
		return "The GitHub App installation cannot access this repository. Add the repository to the installation's repository access, or check that it exists."
	case errors.Is(err, github.ErrTargetScopeNotCanonical):
		return "The scope does not match GitHub's canonical owner/repository spelling. Request the exact spelling GitHub reports."
	case strings.Contains(msg, "is not installed on organization"):
		return "GitHub App is not installed on the target organization. Install it via the GitHub organization settings."
	case strings.Contains(msg, "authentication failed"):
		return "GitHub App credentials are invalid. Verify app_id and private_key in the configuration."
	case strings.Contains(msg, "HTTP 422"):
		return "GitHub refused the token request. The policy may request permissions or repositories the App is not authorized for."
	case strings.Contains(msg, "org_policy_repo required"):
		return "Org-level scope requires org_policy_repo to be set in the app configuration."
	case strings.Contains(msg, "context deadline exceeded"), strings.Contains(msg, "context canceled"):
		return "Request to GitHub API timed out. Check network connectivity and GitHub API status."
	default:
		return "Unexpected GitHub API error. Check the error field for details."
	}
}

// orgPolicyRepoAccessHint names the fix when the installation cannot reach
// the org policy repository. Each hint says the exchange failed closed,
// because an operator who expects a fallback to the requesting repository
// would otherwise look for the fault there.
func orgPolicyRepoAccessHint(repositorySelection string) string {
	const failsClosed = " Exchanges fail closed until then: github-sts does not fall back to the requesting repository's policy."
	switch repositorySelection {
	case "selected":
		return "The org policy repository set by org_policy_repo is not among the selected repositories of the GitHub App installation. An organization owner must add it to the installation's repository access." + failsClosed
	case "all":
		return "The org policy repository set by org_policy_repo does not exist in this organization. Create it, or correct or remove org_policy_repo." + failsClosed
	default:
		return "The org policy repository set by org_policy_repo does not exist or is not among the repositories of the GitHub App installation. Add it to the installation's repository access, or create it." + failsClosed
	}
}

// validateField checks that a user-supplied field contains only safe
// characters and does not exceed the maximum length. This prevents
// Prometheus label cardinality abuse from malicious input.
func validateField(name, value string, maxLen int) error {
	if len(value) > maxLen {
		return fmt.Errorf("%s exceeds maximum length of %d", name, maxLen)
	}
	if !safeFieldPattern.MatchString(value) {
		return fmt.Errorf("%s contains invalid characters", name)
	}
	return nil
}

// msSince returns milliseconds elapsed since start.
func msSince(start time.Time) int64 {
	return time.Since(start).Milliseconds()
}
