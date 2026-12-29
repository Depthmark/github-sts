// Package config loads and validates application configuration from YAML files
// and environment variable overrides.
package config

import (
	"crypto/tls"
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/depthmark/github-sts/internal/bundle"
	"github.com/depthmark/github-sts/internal/oidc"
	"github.com/depthmark/github-sts/internal/policy"
	"github.com/depthmark/github-sts/internal/yamlstrict"
	"github.com/depthmark/go-ghkit"
	"gopkg.in/yaml.v3"
)

// namePattern restricts the name of a pool instance or a cloud identity to the
// same safe character set as handler.safeFieldPattern
// (internal/handler/exchange.go), since instance names become Prometheus
// label values and identity names appear in logs. Duplicated here rather than
// importing internal/handler from internal/config, which would be an unusual
// upward layering dependency for one regex literal.
var namePattern = regexp.MustCompile(`^[a-zA-Z0-9._/\-]+$`)

// maxNameLen caps the name of a pool instance or a cloud identity.
const maxNameLen = 100

// guidPattern matches a Microsoft Entra client or tenant ID, in any case. The
// rule repeats the one in go-ghkit/azure, which checks it again when it opens
// a key: internal/config does not import the one module that links the Azure
// SDK (ADR github-sts/0018, point 3).
var guidPattern = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)

// Settings is the top-level configuration struct.
type Settings struct {
	Server ServerConfig         `yaml:"server"`
	Apps   map[string]AppConfig `yaml:"apps"`
	OIDC   OIDCConfig           `yaml:"oidc"`

	// CloudIdentities are the identities the broker signs App JWTs as in a
	// key management service, by name. YAML only: an environment variable
	// form would be unreadable (ADR github-sts/0020).
	CloudIdentities map[string]CloudIdentityConfig `yaml:"cloud_identities"`

	JTI               JTIConfig       `yaml:"jti"`
	Policy            PolicyConfig    `yaml:"policy"`
	BundleEnforcement string          `yaml:"bundle_enforcement"`
	Bundles           []BundleConfig  `yaml:"bundles"`
	Audit             AuditConfig     `yaml:"audit"`
	Health            HealthConfig    `yaml:"health"`
	Metrics           MetricsConfig   `yaml:"metrics"`
	Tracing           TracingConfig   `yaml:"tracing"`
	RateLimit         RateLimitConfig `yaml:"rate_limit"`
}

// ServerConfig holds HTTP server settings.
type ServerConfig struct {
	Host                  string        `yaml:"host"`
	Port                  int           `yaml:"port"`
	LogLevel              string        `yaml:"log_level"`
	SuppressHealthLogs    bool          `yaml:"suppress_health_logs"`
	ShutdownTimeout       time.Duration `yaml:"shutdown_timeout"`
	TrustForwardedHeaders bool          `yaml:"trust_forwarded_headers"`
	TLS                   TLSConfig     `yaml:"tls"`
}

// TLSConfig holds native TLS/mTLS settings for the HTTP server. TLS is enabled
// implicitly when CertFile and KeyFile are both set. Client certificate
// verification (mTLS) is enabled when ClientCAFile is set.
type TLSConfig struct {
	CertFile       string        `yaml:"cert_file"`
	KeyFile        string        `yaml:"key_file"`
	ClientCAFile   string        `yaml:"client_ca_file"`
	MinVersion     string        `yaml:"min_version"`     // "1.2" (default) | "1.3"
	CipherSuites   []string      `yaml:"cipher_suites"`   // TLS 1.2 only; empty = Go defaults
	ReloadInterval time.Duration `yaml:"reload_interval"` // 0 = disabled
}

// tlsCipherSuiteNames maps IANA cipher suite names to their TLS IDs.
// Built from tls.CipherSuites() — only non-insecure suites are included.
var tlsCipherSuiteNames = func() map[string]uint16 {
	m := make(map[string]uint16)
	for _, cs := range tls.CipherSuites() {
		m[cs.Name] = cs.ID
	}
	return m
}()

// TLSEnabled reports whether native TLS is configured (certificate and key).
func (s *ServerConfig) TLSEnabled() bool {
	return s.TLS.CertFile != "" && s.TLS.KeyFile != ""
}

// ClientAuthEnabled reports whether client certificate verification (mTLS) is
// configured via a trusted client CA.
func (s *ServerConfig) ClientAuthEnabled() bool {
	return s.TLS.ClientCAFile != ""
}

// TLSMinVersion returns the numeric TLS version constant for the configured
// min_version. Defaults to TLS 1.2 when unset.
func (s *ServerConfig) TLSMinVersion() uint16 {
	if s.TLS.MinVersion == "1.3" {
		return tls.VersionTLS13
	}
	return tls.VersionTLS12
}

// TLSCipherSuiteIDs returns the numeric cipher suite IDs for the configured
// names. Returns nil when no suites are configured (Go selects defaults).
func (s *ServerConfig) TLSCipherSuiteIDs() []uint16 {
	if len(s.TLS.CipherSuites) == 0 {
		return nil
	}
	ids := make([]uint16, len(s.TLS.CipherSuites))
	for i, name := range s.TLS.CipherSuites {
		ids[i] = tlsCipherSuiteNames[name]
	}
	return ids
}

// AppConfig holds per-application GitHub App settings. An app is backed by
// either the legacy flat fields (AppID with PrivateKey, PrivateKeyPath or
// Signer) or a pool of physical instances (Instances) — Validate rejects
// configs setting both or neither. Load normalizes the flat form into a single-element Instances
// pool, so every consumer downstream of Load only ever sees the Instances
// shape; see (*Settings).normalizeInstances.
type AppConfig struct {
	// Legacy flat fields. Mutually exclusive with Instances.
	AppID          int64        `yaml:"app_id"`
	PrivateKey     string       `yaml:"private_key"`
	PrivateKeyPath string       `yaml:"private_key_path"`
	Signer         SignerConfig `yaml:"signer"`

	// Instances backs this logical app with a pool of N physical GitHub
	// Apps so github-sts can spread /sts/exchange traffic across
	// independent rate-limit buckets. Populated directly from YAML, or
	// synthesized by Load from the legacy flat fields above.
	Instances []AppInstanceConfig `yaml:"instances"`

	// Rotation controls how AppPool selects among Instances. Only
	// meaningful when Instances is set — Validate rejects it on a
	// flat-form app.
	Rotation RotationConfig `yaml:"rotation"`

	OrgPolicyRepo string `yaml:"org_policy_repo"`

	// PolicyResolution selects how the policy loader resolves an identity
	// when both the requesting repo and the org policy repo could host it.
	// Valid: "org_first" (default when org_policy_repo is set), "repo_first"
	// (legacy; repo overrides org on collision), "org_only" (org repo only,
	// no repo-local fallback). Ignored when org_policy_repo is unset.
	PolicyResolution policy.Resolution `yaml:"policy_resolution"`
}

// AppInstanceConfig holds one physical GitHub App backing a pooled logical
// app (AppConfig.Instances). Each instance has its own app_id and private
// key, and therefore its own independent GitHub rate-limit bucket.
type AppInstanceConfig struct {
	// Name labels this instance in metrics and audit events. Optional —
	// defaults to AppID (stringified) when omitted.
	Name           string `yaml:"name"`
	AppID          int64  `yaml:"app_id"`
	PrivateKey     string `yaml:"private_key"`
	PrivateKeyPath string `yaml:"private_key_path"`

	// Signer names a key held by a key management service. It is the third
	// key source, exclusive with PrivateKey and PrivateKeyPath: with it, the
	// private key never enters this process (ADR github-sts/0018).
	Signer SignerConfig `yaml:"signer"`

	// PEMSigner signs with the key in PrivateKey or PrivateKeyPath. Not
	// serialized: Load populates it. Nil when the instance uses Signer.
	PEMSigner *ghkit.PEMSigner `yaml:"-"`
}

// SignerConfig names a GitHub App key held by a key management service, and
// the cloud identity that signs with it. The same two fields describe every
// cloud: CloudIdentity names an entry of cloud_identities, whose cloud picks
// the provider, and KeyID is the one string that cloud uses to name a key (for
// Azure, the key's URL in the vault; for Vault, the Transit key's path,
// <mount>/keys/<name>). The key identifier's syntax is the provider's, checked
// when the server opens the key (ADR github-sts/0020, github-sts/0023).
type SignerConfig struct {
	CloudIdentity string `yaml:"cloud_identity"`
	KeyID         string `yaml:"key_id"`
}

// IsSet reports whether any signer field is set.
func (c SignerConfig) IsSet() bool {
	return c.CloudIdentity != "" || c.KeyID != ""
}

// CloudIdentityConfig is one identity the broker authenticates to a cloud as,
// defined once under cloud_identities and named by every signer that signs
// as it. Exactly one block is set, Azure or Vault. The broker always
// authenticates by workload identity: it exchanges its Kubernetes service
// account token for this identity (ADR github-sts/0020).
type CloudIdentityConfig struct {
	Azure *AzureIdentityConfig `yaml:"azure"`
	Vault *VaultIdentityConfig `yaml:"vault"`
}

// ProviderAzure names Azure Key Vault (and Managed HSM), the provider of a
// cloud_identities entry with an azure block.
const ProviderAzure = "azure"

// ProviderVault names the Transit secrets engine of HashiCorp Vault, the
// provider of a cloud_identities entry with a vault block.
const ProviderVault = "vault"

// Provider returns the signer provider this identity authenticates to.
func (c CloudIdentityConfig) Provider() string {
	switch {
	case c.Azure != nil:
		return ProviderAzure
	case c.Vault != nil:
		return ProviderVault
	default:
		return ""
	}
}

// AzureIdentityConfig is a Microsoft Entra identity, a user-assigned managed
// identity whose federated credential trusts the broker's service account.
// The fields carry the names Azure gives that resource's properties. Both are
// GUIDs, checked when the server opens a key that signs as the identity.
type AzureIdentityConfig struct {
	ClientID string `yaml:"client_id"`
	TenantID string `yaml:"tenant_id"`
}

// VaultIdentityConfig is a role of Vault's Kubernetes auth method that binds
// the broker's service account. Every field but CACertFile is required, so
// nothing is guessed, and none of them is a secret: the broker holds no Vault
// token of its own and reads no VAULT_* variable (ADR github-sts/0023).
type VaultIdentityConfig struct {
	// Address is Vault's https URL: a scheme, a host and an optional port.
	Address string `yaml:"address"`
	// AuthMount is where the Kubernetes auth method is mounted, without the
	// auth/ prefix.
	AuthMount string `yaml:"auth_mount"`
	// Role is the Kubernetes auth role the broker logs in as.
	Role string `yaml:"role"`
	// TokenFile is the path of a service account token projected for the
	// audience the role expects. It is read again at each login.
	TokenFile string `yaml:"token_file"`
	// CACertFile is the path of the certificates that sign Vault's own, for a
	// private certificate authority. Empty trusts the system's roots.
	CACertFile string `yaml:"ca_cert_file"`
}

// RotationConfig controls how AppPool selects among a logical app's pooled
// instances. Only meaningful when AppConfig.Instances is set.
type RotationConfig struct {
	// Strategy selects the instance-selection algorithm: "round_robin"
	// (default) or "rate_limit_aware" (opt-in).
	Strategy string `yaml:"strategy"`

	// MinRemainingPct applies only to the rate_limit_aware strategy: a
	// candidate whose installation is known to be below this remaining
	// percentage (or out of requests) is tried after the others. Ignored by
	// round_robin.
	MinRemainingPct float64 `yaml:"min_remaining_pct"`

	// MaxAttempts bounds failover fan-out per request. Defaults to
	// min(len(Instances), 3).
	MaxAttempts int `yaml:"max_attempts"`
}

// OIDCConfig holds OIDC validation settings.
type OIDCConfig struct {
	AllowedIssuers []string `yaml:"allowed_issuers"`

	// RequireImmutableSubjectClaims requires GitHub.com Actions subjects to
	// include immutable owner and repository IDs. Separate signed ID claims are
	// still required when this legacy-format escape hatch is false.
	RequireImmutableSubjectClaims bool `yaml:"require_immutable_subject_claims"`

	// GitHubIssuers declares extra GitHub issuers. Each one gets the identity
	// contract of GitHub.com Actions with an immutable subject always required,
	// and reaches only the Apps it lists.
	GitHubIssuers []GitHubIssuerConfig `yaml:"github_issuers"`

	// TrustedJWKSHosts pins additional `jwks_uri` hosts per issuer for
	// providers that publish JWKS on a different host than the issuer
	// (e.g., Google: accounts.google.com → www.googleapis.com). Default
	// behavior is same-host pinning; this map is the escape hatch.
	TrustedJWKSHosts map[string][]string `yaml:"trusted_jwks_hosts"`

	// RequiredAudience, when set, is enforced on every exchange before
	// per-policy audience checks. Defense-in-depth against a permissive or
	// misconfigured policy file leaking cross-RP token acceptance.
	RequiredAudience string `yaml:"required_audience"`
}

// GitHubIssuerConfig declares one GitHub issuer and the Apps it may reach.
type GitHubIssuerConfig struct {
	Issuer string   `yaml:"issuer"`
	Apps   []string `yaml:"apps"`
}

// JTIConfig holds JTI replay prevention settings.
type JTIConfig struct {
	Backend  string        `yaml:"backend"`
	RedisURL string        `yaml:"redis_url"`
	TTL      time.Duration `yaml:"ttl"`
}

// PolicyConfig holds trust policy loader settings.
type PolicyConfig struct {
	BasePath string        `yaml:"base_path"`
	CacheTTL time.Duration `yaml:"cache_ttl"`
}

// AuditConfig holds audit logging settings.
type AuditConfig struct {
	FileEnabled bool   `yaml:"file_enabled"`
	FilePath    string `yaml:"file_path"`
	BufferSize  int    `yaml:"buffer_size"`
}

// HealthConfig holds health endpoint settings.
type HealthConfig struct {
	AuthToken string `yaml:"auth_token"`
}

// MetricsConfig holds Prometheus metrics settings.
type MetricsConfig struct {
	Enabled               bool          `yaml:"enabled"`
	AuthToken             string        `yaml:"auth_token"`
	RateLimitPollEnabled  bool          `yaml:"rate_limit_poll_enabled"`
	RateLimitPollInterval time.Duration `yaml:"rate_limit_poll_interval"`

	// RateLimitPollForceCountedInterval bounds how long the poller's
	// conditional-GET probe can keep answering from a cached etag before it
	// pays for another counted read. Left uncapped, only the very first
	// probe per token (which is cached for close to an hour) is ever
	// trustworthy for an installation token: every 304 after it reports a
	// fake, unused bucket (see QuotaStore.replacesQuota) and is correctly
	// dropped, so a drain this poller's own calls never observed — client
	// traffic, or a probe run directly against the bucket — stays invisible
	// for up to that hour. <= 0 forces every probe to be counted.
	RateLimitPollForceCountedInterval time.Duration `yaml:"rate_limit_poll_force_counted_interval"`

	ReachabilityProbeEnabled  bool          `yaml:"reachability_probe_enabled"`
	ReachabilityProbeInterval time.Duration `yaml:"reachability_probe_interval"`
}

// TracingConfig holds OpenTelemetry trace export settings.
//
// Disabled by default. Traces are sampled diagnostics, not an audit trail --
// the audit log remains the system of record for authorization decisions, and
// nothing here should be relied on for compliance.
//
// SampleRatio defaults to 1.0 and should stay there. The exchange result is
// not known when a head sampler runs, so sampling below 1.0 discards denials
// and pool failovers at random -- exactly the traces worth keeping. Select on
// the result in the Collector's tail sampler instead.
type TracingConfig struct {
	Enabled bool `yaml:"enabled"`

	// Endpoint is the OTLP collector address ("host:port" for grpc, or a URL
	// for http). Empty falls back to the standard OTEL_EXPORTER_OTLP_ENDPOINT
	// handling in the OpenTelemetry SDK.
	Endpoint string `yaml:"endpoint"`

	// Protocol is "grpc" (default) or "http".
	Protocol string `yaml:"protocol"`

	// Insecure disables transport security. Intended for a collector reached
	// over loopback or a trusted pod network, not for an internet endpoint.
	Insecure bool `yaml:"insecure"`

	SampleRatio float64       `yaml:"sample_ratio"`
	Timeout     time.Duration `yaml:"timeout"`
	ServiceName string        `yaml:"service_name"`
	Environment string        `yaml:"environment"`

	// Headers are sent with every OTLP export, for a collector requiring
	// authentication. Values are credentials: keep them in the environment
	// rather than a committed config file.
	Headers map[string]string `yaml:"headers"`
}

// BundleConfig holds one OPA bundle setting for the org-rego guardrail layer.
// The broker loads every configured bundle, discovers every package exposing a
// decision document, and consults them on each token exchange between the YAML
// policy match and the GitHub API mint. A deny returns 403 org_policy_denied;
// the YAML policy and all bundle decisions must allow.
//
// OCI bundle refs require cosign verification settings unless explicitly
// configured to skip verification. PollInterval, MaxStaleness, and FailMode
// control reload and stale-bundle behavior. The
// defaults are conservative: a 5 minute poll, a 10 minute staleness ceiling,
// and fail-closed when stale.
type BundleConfig struct {
	Name                   string         `yaml:"name"`
	Ref                    string         `yaml:"ref"`
	Apps                   []string       `yaml:"apps"`
	ExpectedPolicyRevision string         `yaml:"expected_policy_revision"`
	AllowMutableRef        bool           `yaml:"allow_mutable_ref"`
	Cosign                 CosignConfig   `yaml:"cosign"`
	Registry               RegistryConfig `yaml:"registry"`
	PollInterval           time.Duration  `yaml:"poll_interval"`
	MaxStaleness           time.Duration  `yaml:"max_staleness"`
	FailMode               string         `yaml:"fail_mode"`
}

// Bundle enforcement modes.
const (
	BundleEnforcementRequired = "required"
	BundleEnforcementOptional = "optional"
)

// Bundle fail mode constants. closed is the secure default — when the
// bundle exceeds MaxStaleness, eval refuses with bundle_stale. open is
// the availability-first option — eval proceeds with a stale bundle but
// emits a warning + metric per request so operators see the drift.
const (
	BundleFailModeClosed = "closed"
	BundleFailModeOpen   = "open"
)

// CosignConfig holds cosign verification parameters. OCI bundle refs require
// either keyless certificate identity/issuer fields or PublicKeyRef, unless
// SkipVerification is explicitly enabled for local/private-registry use.
type CosignConfig struct {
	CertificateIdentityRegexp string `yaml:"certificate_identity_regexp"`
	CertificateOIDCIssuer     string `yaml:"certificate_oidc_issuer"`
	PublicKeyRef              string `yaml:"public_key_ref"`
	SkipVerification          bool   `yaml:"skip_verification"`
}

// RegistryConfig holds optional OCI registry authentication settings.
type RegistryConfig struct {
	Auth RegistryAuthConfig `yaml:"auth"`
}

// RegistryAuthConfig currently supports basic auth only. Password material must
// be referenced through a file or environment variable, never inline config.
type RegistryAuthConfig struct {
	Mode         string `yaml:"mode"`
	Username     string `yaml:"username"`
	PasswordFile string `yaml:"password_file"`
	PasswordEnv  string `yaml:"password_env"`
}

// RateLimitConfig holds per-IP rate limiting settings.
type RateLimitConfig struct {
	Enabled     bool     `yaml:"enabled"`
	Rate        float64  `yaml:"rate"`
	Burst       int      `yaml:"burst"`
	ExemptCIDRs []string `yaml:"exempt_cidrs"`
}

// defaults returns a Settings with default values applied.
func defaults() *Settings {
	return &Settings{
		Server: ServerConfig{
			Host:               "0.0.0.0",
			Port:               8080,
			LogLevel:           "info",
			SuppressHealthLogs: true,
			ShutdownTimeout:    10 * time.Second,
		},
		Apps: make(map[string]AppConfig),
		OIDC: OIDCConfig{
			AllowedIssuers:                nil,
			RequireImmutableSubjectClaims: true,
		},
		JTI: JTIConfig{
			Backend: "memory",
			TTL:     1 * time.Hour,
		},
		Policy: PolicyConfig{
			BasePath: ".github/sts",
			CacheTTL: 60 * time.Second,
		},
		Audit: AuditConfig{
			FileEnabled: true,
			FilePath:    "/var/log/github-sts/audit.json",
			BufferSize:  1024,
		},
		Metrics: MetricsConfig{
			Enabled:                           true,
			RateLimitPollEnabled:              true,
			RateLimitPollInterval:             60 * time.Second,
			RateLimitPollForceCountedInterval: 5 * time.Minute,
			ReachabilityProbeEnabled:          true,
			ReachabilityProbeInterval:         30 * time.Second,
		},
		Tracing: TracingConfig{
			Enabled:     false,
			Protocol:    "grpc",
			SampleRatio: 1.0,
			Timeout:     10 * time.Second,
			ServiceName: "github-sts",
		},
		RateLimit: RateLimitConfig{
			Enabled: false,
			Rate:    10,
			Burst:   20,
		},
	}
}

// Load reads configuration from a YAML file and applies environment variable
// overrides. If path is empty, only defaults and env vars are used.
func Load(path string) (*Settings, error) {
	cfg := defaults()

	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("reading config file: %w", err)
		}
		if hasTopLevelYAMLKey(data, "bundle") {
			return nil, fmt.Errorf("parsing config file: field bundle is no longer supported; use bundles")
		}
		if err := yamlstrict.Decode(data, cfg); err != nil {
			return nil, fmt.Errorf("parsing config file: %w", err)
		}
	}

	if err := applyEnvOverrides(cfg); err != nil {
		return nil, fmt.Errorf("applying environment overrides: %w", err)
	}

	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("config validation: %w", err)
	}

	cfg.normalizeInstances()

	if err := cfg.parsePrivateKeys(); err != nil {
		return nil, fmt.Errorf("parsing private keys: %w", err)
	}

	return cfg, nil
}

func hasTopLevelYAMLKey(data []byte, field string) bool {
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil || len(root.Content) != 1 {
		return false
	}
	document := root.Content[0]
	if document.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(document.Content); i += 2 {
		if document.Content[i].Value == field {
			return true
		}
	}
	return false
}

// Validate checks configuration for required fields and consistency.
func (s *Settings) Validate() error {
	switch s.BundleEnforcement {
	case BundleEnforcementRequired, BundleEnforcementOptional:
		// valid
	case "":
		return fmt.Errorf("bundle_enforcement is required")
	default:
		return fmt.Errorf("bundle_enforcement must be %q or %q (got %q)", BundleEnforcementRequired, BundleEnforcementOptional, s.BundleEnforcement)
	}

	if len(s.Apps) == 0 {
		return fmt.Errorf("at least one app must be configured")
	}

	for name, app := range s.Apps {
		hasFlatForm := app.AppID != 0 || app.PrivateKey != "" || app.PrivateKeyPath != "" || app.Signer.IsSet()
		hasInstances := len(app.Instances) > 0

		if hasFlatForm && hasInstances {
			return fmt.Errorf("app %q: app_id/private_key/private_key_path/signer and instances are mutually exclusive", name)
		}

		if hasInstances {
			if err := validateInstances(name, app.Instances); err != nil {
				return err
			}
		} else {
			if app.AppID == 0 {
				return fmt.Errorf("app %q: app_id is required", name)
			}
			if err := validateKeySource(fmt.Sprintf("app %q", name), app.PrivateKey, app.PrivateKeyPath, app.Signer); err != nil {
				return err
			}
		}

		// rotation: is only meaningful on a pooled app — otherwise it's
		// valid YAML that would silently do nothing.
		hasRotation := app.Rotation.Strategy != "" || app.Rotation.MinRemainingPct != 0 || app.Rotation.MaxAttempts != 0
		if hasRotation && !hasInstances {
			return fmt.Errorf("app %q: rotation has no effect without instances (it does not apply to a flat app_id/private_key config)", name)
		}
		if hasInstances {
			if err := validateRotation(&app.Rotation, len(app.Instances)); err != nil {
				return fmt.Errorf("app %q: %w", name, err)
			}
		}

		// Default and validate policy_resolution. The mode is only meaningful
		// when an org policy repo is configured; otherwise it is ignored.
		if app.OrgPolicyRepo != "" {
			if app.PolicyResolution == "" {
				app.PolicyResolution = policy.ResolutionOrgFirst
			}
			if !policy.ValidResolution(app.PolicyResolution) {
				return fmt.Errorf("app %q: policy_resolution must be one of org_first, repo_first, org_only (got %q)", name, app.PolicyResolution)
			}
		} else if app.PolicyResolution != "" {
			// Modes that consult the org repo make no sense without one.
			if app.PolicyResolution == policy.ResolutionOrgFirst || app.PolicyResolution == policy.ResolutionOrgOnly {
				return fmt.Errorf("app %q: policy_resolution=%q requires org_policy_repo", name, app.PolicyResolution)
			}
			if !policy.ValidResolution(app.PolicyResolution) {
				return fmt.Errorf("app %q: policy_resolution must be one of org_first, repo_first, org_only (got %q)", name, app.PolicyResolution)
			}
		}

		s.Apps[name] = app
	}

	if err := s.validateOneKeySourceKind(); err != nil {
		return err
	}

	if err := s.validateCloudIdentities(); err != nil {
		return err
	}

	if s.JTI.Backend == "redis" && s.RedisURL() == "" {
		return fmt.Errorf("jti.redis_url is required when backend is redis")
	}

	if err := s.validateBundles(); err != nil {
		return err
	}

	if s.Server.Port < 1 || s.Server.Port > 65535 {
		return fmt.Errorf("server.port must be between 1 and 65535")
	}

	hasCert := s.Server.TLS.CertFile != ""
	hasKey := s.Server.TLS.KeyFile != ""
	if hasCert != hasKey {
		return fmt.Errorf("server.tls.cert_file and server.tls.key_file must be set together")
	}
	if s.Server.TLS.ClientCAFile != "" && !hasCert {
		return fmt.Errorf("server.tls.client_ca_file requires server.tls.cert_file and server.tls.key_file")
	}
	switch s.Server.TLS.MinVersion {
	case "", "1.2", "1.3":
		// valid
	default:
		return fmt.Errorf("server.tls.min_version must be \"1.2\" or \"1.3\" (got %q)", s.Server.TLS.MinVersion)
	}
	if s.Server.TLS.MinVersion == "1.3" && len(s.Server.TLS.CipherSuites) > 0 {
		return fmt.Errorf("server.tls.cipher_suites has no effect when min_version is \"1.3\" and must not be set")
	}
	for _, name := range s.Server.TLS.CipherSuites {
		if _, ok := tlsCipherSuiteNames[name]; !ok {
			return fmt.Errorf("server.tls.cipher_suites: unknown or insecure cipher suite %q", name)
		}
	}
	if s.Server.TLS.ReloadInterval != 0 && !hasCert {
		return fmt.Errorf("server.tls.reload_interval requires server.tls.cert_file and server.tls.key_file")
	}

	level := strings.ToLower(s.Server.LogLevel)
	switch level {
	case "debug", "info", "warn", "error":
		// valid
	default:
		return fmt.Errorf("server.log_level must be debug, info, warn, or error")
	}

	if len(s.OIDC.AllowedIssuers) == 0 {
		return fmt.Errorf("oidc.allowed_issuers must contain at least one issuer")
	}
	for i, issuer := range s.OIDC.AllowedIssuers {
		if err := validateIssuerURL(issuer); err != nil {
			return fmt.Errorf("oidc.allowed_issuers[%d]: %w", i, err)
		}
	}
	if err := s.validateGitHubIssuers(); err != nil {
		return err
	}

	if s.RateLimit.Enabled {
		if math.IsNaN(s.RateLimit.Rate) || math.IsInf(s.RateLimit.Rate, 0) || s.RateLimit.Rate <= 0 {
			return fmt.Errorf("rate_limit.rate must be positive when rate limiting is enabled")
		}
		if s.RateLimit.Burst <= 0 {
			return fmt.Errorf("rate_limit.burst must be positive when rate limiting is enabled")
		}
		for _, cidr := range s.RateLimit.ExemptCIDRs {
			if _, _, err := net.ParseCIDR(cidr); err != nil {
				return fmt.Errorf("rate_limit.exempt_cidrs: invalid CIDR %q: %w", cidr, err)
			}
		}
	}

	if s.Tracing.Enabled {
		switch strings.ToLower(s.Tracing.Protocol) {
		case "", "grpc", "http", "http/protobuf":
			// valid
		default:
			return fmt.Errorf("tracing.protocol must be grpc or http (got %q)", s.Tracing.Protocol)
		}

		r := s.Tracing.SampleRatio
		if math.IsNaN(r) || math.IsInf(r, 0) || r < 0 || r > 1 {
			return fmt.Errorf("tracing.sample_ratio must be between 0 and 1 (got %v)", r)
		}

		if s.Tracing.Timeout <= 0 {
			return fmt.Errorf("tracing.timeout must be positive when tracing is enabled")
		}

		if s.Tracing.ServiceName == "" {
			return fmt.Errorf("tracing.service_name must not be empty when tracing is enabled")
		}
	}

	return nil
}

// validateInstances validates a pooled app's instance list: each instance
// needs an app_id and exactly one key source, an optional name must
// match the same safe character set used for Prometheus label values
// elsewhere, and app_id must be unique within this one pool (a duplicate
// here almost certainly means the same physical App was pasted in twice).
// app_id reuse *across* different logical apps' pools is intentionally not
// checked here — see (*Settings).DuplicateAppIDWarnings.
func validateInstances(appName string, instances []AppInstanceConfig) error {
	seen := make(map[int64]string, len(instances))
	nameSeen := make(map[string]string, len(instances))
	for i, inst := range instances {
		label := inst.Name
		if label == "" {
			label = fmt.Sprintf("#%d", i)
		}

		if inst.AppID == 0 {
			return fmt.Errorf("app %q: instances[%d]: app_id is required", appName, i)
		}
		if err := validateKeySource(fmt.Sprintf("app %q: instance %s", appName, label), inst.PrivateKey, inst.PrivateKeyPath, inst.Signer); err != nil {
			return err
		}
		if inst.Name != "" {
			if err := validateName(fmt.Sprintf("app %q: instance %s", appName, label), inst.Name); err != nil {
				return err
			}
		}
		if prev, dup := seen[inst.AppID]; dup {
			return fmt.Errorf("app %q: duplicate app_id %d within pool (instances %s and %s)", appName, inst.AppID, prev, label)
		}
		seen[inst.AppID] = label

		// Compare the *effective* name — inst.Name, or the app_id-as-string
		// default normalizeInstances will later fill in when it's empty —
		// so an explicit name colliding with another instance's future
		// default is caught here too, not just two explicit names matching.
		effectiveName := inst.Name
		if effectiveName == "" {
			effectiveName = strconv.FormatInt(inst.AppID, 10)
		}
		if prev, dup := nameSeen[effectiveName]; dup {
			return fmt.Errorf("app %q: instance name %q used by both instances %s and %s", appName, effectiveName, prev, label)
		}
		nameSeen[effectiveName] = label
	}
	return nil
}

// validateKeySource checks that exactly one of private_key, private_key_path
// and signer gives an App its key, and that a signer names a cloud identity
// and a key. prefix names the app, or the app and instance, in the error.
// That the identity exists is validateCloudIdentities' check. The key
// identifier's syntax belongs to its provider and is checked when the server
// opens the key, still before it takes traffic.
func validateKeySource(prefix, privateKey, privateKeyPath string, sc SignerConfig) error {
	var set []string
	if privateKey != "" {
		set = append(set, "private_key")
	}
	if privateKeyPath != "" {
		set = append(set, "private_key_path")
	}
	if sc.IsSet() {
		set = append(set, "signer")
	}
	switch {
	case len(set) == 0:
		return fmt.Errorf("%s: one of private_key, private_key_path or signer is required", prefix)
	case len(set) > 1:
		return fmt.Errorf("%s: %s are mutually exclusive", prefix, strings.Join(set, " and "))
	}
	if !sc.IsSet() {
		return nil
	}
	if sc.CloudIdentity == "" {
		return fmt.Errorf("%s: signer.cloud_identity is required: the name of the cloud_identities entry that signs with this key", prefix)
	}
	if sc.KeyID == "" {
		return fmt.Errorf("%s: signer.key_id is required", prefix)
	}
	return nil
}

// validateName checks the name of a pool instance or a cloud identity against
// maxNameLen and namePattern. prefix names what is named, in the error.
func validateName(prefix, name string) error {
	if len(name) > maxNameLen {
		return fmt.Errorf("%s: name exceeds maximum length of %d", prefix, maxNameLen)
	}
	if !namePattern.MatchString(name) {
		return fmt.Errorf("%s: name contains invalid characters", prefix)
	}
	return nil
}

// validateEntraID checks that value, the setting at path, is a Microsoft
// Entra ID: present and a GUID. what says which ID it is, in the error.
func validateEntraID(path, value, what string) error {
	if value == "" {
		return fmt.Errorf("%s is required: %s", path, what)
	}
	if !guidPattern.MatchString(value) {
		return fmt.Errorf("%s %q is not a GUID: it must be %s", path, value, what)
	}
	return nil
}

// validateCloudIdentity checks that ci sets exactly one cloud, with all of
// its fields. prefix is the entry's path, in the error.
func validateCloudIdentity(prefix string, ci CloudIdentityConfig) error {
	switch {
	case ci.Azure != nil && ci.Vault != nil:
		return fmt.Errorf("%s: azure and vault are mutually exclusive: define one identity for each", prefix)
	case ci.Azure != nil:
		if err := validateEntraID(prefix+".azure.client_id", ci.Azure.ClientID, "the client ID of the user-assigned managed identity"); err != nil {
			return err
		}
		return validateEntraID(prefix+".azure.tenant_id", ci.Azure.TenantID, "the tenant ID of the user-assigned managed identity")
	case ci.Vault != nil:
		return validateVaultIdentity(prefix+".vault", ci.Vault)
	default:
		return fmt.Errorf("%s: one of azure or vault is required, the clouds github-sts signs in", prefix)
	}
}

// validateVaultIdentity checks that every required field of a Vault identity
// is set and that its address is an https URL. go-ghkit/vault checks the rest
// of each field's syntax when the server opens a key, still before it takes
// traffic. path is the block's path, in the error.
func validateVaultIdentity(path string, v *VaultIdentityConfig) error {
	for _, field := range []struct{ name, value, what string }{
		{"address", v.Address, "Vault's https URL"},
		{"auth_mount", v.AuthMount, "the path the Kubernetes auth method is mounted at, such as kubernetes"},
		{"role", v.Role, "the Kubernetes auth role that binds the broker's service account"},
		{"token_file", v.TokenFile, "the path of a service account token projected for the audience the role expects"},
	} {
		if strings.TrimSpace(field.value) == "" {
			return fmt.Errorf("%s.%s is required: %s", path, field.name, field.what)
		}
	}
	if u, err := url.Parse(v.Address); err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("%s.address %q must be an https URL: over plain http, the service account token and the Vault token would cross the network in clear", path, v.Address)
	}
	return nil
}

// validateIssuerURL refuses an OIDC issuer whose URL is not https. Over plain
// http, a party on the network path between the broker and the issuer can serve
// forged discovery and JWKS documents and then sign tokens for any subject. A
// loopback http issuer is still accepted, so a local broker can point at a test
// server, but never a production issuer.
func validateIssuerURL(issuer string) error {
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" {
		return fmt.Errorf("must be an absolute URL (got %q)", issuer)
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" && isLoopbackHost(u.Hostname()) {
		return nil
	}
	return fmt.Errorf("must be an https URL: over plain http, discovery and JWKS can be forged on the network path (got %q)", issuer)
}

// isLoopbackHost reports whether host is the loopback address of this machine.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

// validateCloudIdentities checks that every cloud identity has a valid name
// and sets exactly one cloud with all of its fields, that every signer names
// one that exists, and that every one is named by a signer. An identity no key
// signs as is either a typo on the signer's side or a grant nobody uses; both
// are refused rather than ignored. Identities and apps are walked in name
// order, so a configuration with several mistakes reports the same one on
// every start.
func (s *Settings) validateCloudIdentities() error {
	names := make([]string, 0, len(s.CloudIdentities))
	for name := range s.CloudIdentities {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		ci := s.CloudIdentities[name]
		prefix := "cloud_identities." + name
		if err := validateName(prefix, name); err != nil {
			return err
		}
		if err := validateCloudIdentity(prefix, ci); err != nil {
			return err
		}
	}

	used := make(map[string]bool, len(s.CloudIdentities))
	check := func(prefix string, sc SignerConfig) error {
		if !sc.IsSet() {
			return nil
		}
		if _, ok := s.CloudIdentities[sc.CloudIdentity]; !ok {
			if len(names) == 0 {
				return fmt.Errorf("%s: signer.cloud_identity %q is not defined: cloud_identities is empty", prefix, sc.CloudIdentity)
			}
			return fmt.Errorf("%s: signer.cloud_identity %q is not defined in cloud_identities (defined: %s)", prefix, sc.CloudIdentity, strings.Join(names, ", "))
		}
		used[sc.CloudIdentity] = true
		return nil
	}
	appNames := make([]string, 0, len(s.Apps))
	for name := range s.Apps {
		appNames = append(appNames, name)
	}
	sort.Strings(appNames)
	for _, name := range appNames {
		app := s.Apps[name]
		if len(app.Instances) == 0 {
			if err := check(fmt.Sprintf("app %q", name), app.Signer); err != nil {
				return err
			}
			continue
		}
		for i, inst := range app.Instances {
			label := inst.Name
			if label == "" {
				label = fmt.Sprintf("#%d", i)
			}
			if err := check(fmt.Sprintf("app %q: instance %s", name, label), inst.Signer); err != nil {
				return err
			}
		}
	}
	for _, name := range names {
		if !used[name] {
			return fmt.Errorf("cloud_identities.%s: no signer names this identity: remove it, or set signer.cloud_identity on the keys that sign as it", name)
		}
	}
	return nil
}

// validateOneKeySourceKind enforces that a broker either signs every App JWT
// with a key held by a key management service, or holds a PEM for every App
// instance. With a mix, "this broker holds no private key" stops being one
// fact an operator can check, and nothing may fall back from one kind to the
// other (ADR github-sts/0018).
func (s *Settings) validateOneKeySourceKind() error {
	type source struct{ app, instance, field string }
	var signers, pems []source
	add := func(app, instance string, appID int64, privateKey string, sc SignerConfig) {
		if instance == "" {
			instance = strconv.FormatInt(appID, 10)
		}
		switch {
		case sc.IsSet():
			signers = append(signers, source{app, instance, "signer"})
		case privateKey != "":
			pems = append(pems, source{app, instance, "private_key"})
		default:
			pems = append(pems, source{app, instance, "private_key_path"})
		}
	}
	for name, app := range s.Apps {
		if len(app.Instances) == 0 {
			add(name, "", app.AppID, app.PrivateKey, app.Signer)
			continue
		}
		for _, inst := range app.Instances {
			add(name, inst.Name, inst.AppID, inst.PrivateKey, inst.Signer)
		}
	}
	if len(signers) == 0 || len(pems) == 0 {
		return nil
	}
	first := func(list []source) source {
		slices.SortFunc(list, func(a, b source) int {
			return strings.Compare(a.app+"\x00"+a.instance, b.app+"\x00"+b.instance)
		})
		return list[0]
	}
	v, p := first(signers), first(pems)
	return fmt.Errorf("every app instance must use signer, or every one private_key or private_key_path, never a mix: app %q instance %q uses %s, app %q instance %q uses %s",
		v.app, v.instance, v.field, p.app, p.instance, p.field)
}

func (s *Settings) validateBundles() error {
	if s.BundleEnforcement == BundleEnforcementRequired && len(s.Bundles) == 0 {
		return fmt.Errorf("at least one bundle is required when bundle_enforcement is %q", BundleEnforcementRequired)
	}

	seen := make(map[string]struct{}, len(s.Bundles))
	globalBundles := 0
	for i, b := range s.Bundles {
		prefix := fmt.Sprintf("bundles[%d]", i)
		if b.Name == "" {
			return fmt.Errorf("%s.name is required", prefix)
		}
		if _, ok := seen[b.Name]; ok {
			return fmt.Errorf("bundle name %q is duplicated", b.Name)
		}
		seen[b.Name] = struct{}{}
		if b.Ref == "" {
			return fmt.Errorf("%s.ref is required", prefix)
		}
		if b.ExpectedPolicyRevision == "" {
			if s.BundleEnforcement == BundleEnforcementRequired {
				return fmt.Errorf("%s.expected_policy_revision is required when bundle_enforcement is %q", prefix, BundleEnforcementRequired)
			}
		} else if _, err := bundle.ParsePolicyRevision(b.ExpectedPolicyRevision); err != nil {
			return fmt.Errorf("%s.expected_policy_revision is invalid: %w", prefix, err)
		}
		if err := s.validateBundleApps(prefix, b.Apps); err != nil {
			return err
		}
		isOCI := strings.HasPrefix(b.Ref, "oci://")
		isPinnedOCI := isPinnedOCIRef(b.Ref)
		switch s.BundleEnforcement {
		case BundleEnforcementRequired:
			if b.AllowMutableRef {
				return fmt.Errorf("%s.allow_mutable_ref cannot be true when bundle_enforcement is %q", prefix, BundleEnforcementRequired)
			}
			if !isPinnedOCI {
				return fmt.Errorf("%s.ref must be an OCI reference pinned exactly to @sha256: followed by 64 lowercase hexadecimal characters when bundle_enforcement is %q", prefix, BundleEnforcementRequired)
			}
			if b.Cosign.SkipVerification {
				return fmt.Errorf("%s.cosign.skip_verification cannot be true when bundle_enforcement is %q", prefix, BundleEnforcementRequired)
			}
		case BundleEnforcementOptional:
			switch {
			case b.AllowMutableRef && !isOCI:
				return fmt.Errorf("%s.allow_mutable_ref can only be true for mutable OCI refs", prefix)
			case b.AllowMutableRef && isPinnedOCI:
				return fmt.Errorf("%s.allow_mutable_ref cannot be true for a digest-pinned OCI ref", prefix)
			case isOCI && !isPinnedOCI && !b.AllowMutableRef:
				return fmt.Errorf("%s.allow_mutable_ref must be true for a mutable OCI ref", prefix)
			}
		}
		if isOCI {
			hasKeyless := b.Cosign.CertificateIdentityRegexp != "" || b.Cosign.CertificateOIDCIssuer != ""
			hasPublicKey := b.Cosign.PublicKeyRef != ""
			if b.Cosign.SkipVerification && (hasKeyless || hasPublicKey) {
				return fmt.Errorf("%s.cosign.skip_verification cannot be combined with certificate identity/issuer or public_key_ref", prefix)
			}
			if hasKeyless && hasPublicKey {
				return fmt.Errorf("%s.cosign must use either keyless certificate identity/issuer or public_key_ref, not both", prefix)
			}
			if !b.Cosign.SkipVerification && !hasKeyless && !hasPublicKey {
				return fmt.Errorf("%s.cosign requires certificate_identity_regexp and certificate_oidc_issuer, public_key_ref, or skip_verification=true, for oci bundles", prefix)
			}
			if hasKeyless && b.Cosign.CertificateIdentityRegexp == "" {
				return fmt.Errorf("%s.cosign.certificate_identity_regexp is required for keyless oci bundles", prefix)
			}
			if hasKeyless && b.Cosign.CertificateOIDCIssuer == "" {
				return fmt.Errorf("%s.cosign.certificate_oidc_issuer is required for keyless oci bundles", prefix)
			}
		}
		if err := validateRegistryAuth(prefix, b.Registry.Auth); err != nil {
			return err
		}
		if b.Cosign.CertificateIdentityRegexp != "" {
			if _, err := regexp.Compile(b.Cosign.CertificateIdentityRegexp); err != nil {
				return fmt.Errorf("%s.cosign.certificate_identity_regexp: invalid regex: %w", prefix, err)
			}
		}
		if b.PollInterval == 0 {
			b.PollInterval = 5 * time.Minute
		}
		if b.MaxStaleness == 0 {
			b.MaxStaleness = 10 * time.Minute
		}
		if b.FailMode == "" {
			b.FailMode = BundleFailModeClosed
		}
		if b.PollInterval <= 0 {
			return fmt.Errorf("%s.poll_interval must be positive (got %s)", prefix, b.PollInterval)
		}
		if b.MaxStaleness <= 0 {
			return fmt.Errorf("%s.max_staleness must be positive (got %s)", prefix, b.MaxStaleness)
		}
		if b.MaxStaleness < b.PollInterval {
			return fmt.Errorf("%s.max_staleness (%s) must be >= poll_interval (%s)", prefix, b.MaxStaleness, b.PollInterval)
		}
		switch b.FailMode {
		case BundleFailModeClosed, BundleFailModeOpen:
			// valid
		default:
			return fmt.Errorf("%s.fail_mode must be %q or %q (got %q)", prefix, BundleFailModeClosed, BundleFailModeOpen, b.FailMode)
		}
		if s.BundleEnforcement == BundleEnforcementRequired && len(b.Apps) == 0 {
			globalBundles++
			if b.FailMode != BundleFailModeClosed {
				return fmt.Errorf("%s.fail_mode must be %q for the globally applicable baseline when bundle_enforcement is %q", prefix, BundleFailModeClosed, BundleEnforcementRequired)
			}
		}
		s.Bundles[i] = b
	}
	if s.BundleEnforcement == BundleEnforcementRequired && globalBundles != 1 {
		return fmt.Errorf("bundle_enforcement %q requires exactly one globally applicable bundle with apps empty (got %d)", BundleEnforcementRequired, globalBundles)
	}
	return nil
}

// validateRotation validates a pooled app's rotation config in place,
// applying defaults for strategy and max_attempts when left unset.
func validateRotation(r *RotationConfig, numInstances int) error {
	switch r.Strategy {
	case "":
		r.Strategy = "round_robin"
	case "round_robin", "rate_limit_aware":
		// valid
	default:
		return fmt.Errorf("rotation.strategy must be round_robin or rate_limit_aware (got %q)", r.Strategy)
	}
	if r.MinRemainingPct < 0 || r.MinRemainingPct >= 100 {
		return fmt.Errorf("rotation.min_remaining_pct must be in [0,100) (got %v)", r.MinRemainingPct)
	}
	if r.MaxAttempts < 0 {
		return fmt.Errorf("rotation.max_attempts must be >= 1 (got %d)", r.MaxAttempts)
	}
	if r.MaxAttempts == 0 {
		r.MaxAttempts = numInstances
		if r.MaxAttempts > 3 {
			r.MaxAttempts = 3
		}
	}
	return nil
}

func isPinnedOCIRef(ref string) bool {
	const (
		ociPrefix    = "oci://"
		digestMarker = "@sha256:"
	)
	if !strings.HasPrefix(ref, ociPrefix) {
		return false
	}
	marker := strings.LastIndex(ref, digestMarker)
	if marker <= len(ociPrefix) {
		return false
	}
	digest := ref[marker+len(digestMarker):]
	if len(digest) != 64 {
		return false
	}
	for _, c := range digest {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// validateGitHubIssuers refuses any declared issuer github-sts cannot apply the
// GitHub.com identity contract to, or that would reach an App by accident.
func (s *Settings) validateGitHubIssuers() error {
	seen := make(map[string]struct{}, len(s.OIDC.GitHubIssuers))
	for i, declared := range s.OIDC.GitHubIssuers {
		prefix := fmt.Sprintf("oidc.github_issuers[%d]", i)
		if _, ok := oidc.GitHubIssuerInstance(declared.Issuer); !ok {
			return fmt.Errorf("%s.issuer must be %s/<enterprise-slug> (got %q)", prefix, oidc.GitHubActionsIssuer, declared.Issuer)
		}
		if _, ok := seen[declared.Issuer]; ok {
			return fmt.Errorf("%s.issuer duplicates an earlier issuer (got %q)", prefix, declared.Issuer)
		}
		seen[declared.Issuer] = struct{}{}
		if !slices.Contains(s.OIDC.AllowedIssuers, declared.Issuer) {
			return fmt.Errorf("%s.issuer must also be listed in oidc.allowed_issuers (got %q)", prefix, declared.Issuer)
		}
		if len(declared.Apps) == 0 {
			return fmt.Errorf("%s.apps must list at least one app", prefix)
		}
		if err := s.validateBundleApps(prefix, declared.Apps); err != nil {
			return err
		}
	}
	return nil
}

func (s *Settings) validateBundleApps(prefix string, apps []string) error {
	seen := make(map[string]struct{}, len(apps))
	for _, app := range apps {
		if app == "" {
			return fmt.Errorf("%s.apps must not contain empty app names", prefix)
		}
		if _, ok := seen[app]; ok {
			return fmt.Errorf("%s.apps contains duplicate app %q", prefix, app)
		}
		seen[app] = struct{}{}
		if _, ok := s.Apps[app]; !ok {
			return fmt.Errorf("%s.apps references unknown app %q", prefix, app)
		}
	}
	return nil
}

// DuplicateAppIDWarnings returns a human-readable warning for every app_id
// that appears in more than one logical app's pool. This is deliberately
// not a validation error (see Validate/validateInstances, which only
// enforces uniqueness *within* one pool): today's config has never forbidden
// two logical app names from sharing an app_id, and rejecting it now would
// be a silent breaking change for any deployment that already does this.
//
// Must be called after a successful Load (which normalizes every app's
// Instances list before returning) — this walks Instances directly and
// won't see a flat-form app's app_id otherwise.
func (s *Settings) DuplicateAppIDWarnings() []string {
	type owner struct {
		appName  string
		instance string
	}
	byAppID := make(map[int64][]owner)
	for name, app := range s.Apps {
		for _, inst := range app.Instances {
			label := inst.Name
			if label == "" {
				label = strconv.FormatInt(inst.AppID, 10)
			}
			byAppID[inst.AppID] = append(byAppID[inst.AppID], owner{appName: name, instance: label})
		}
	}

	var warnings []string
	for appID, owners := range byAppID {
		names := make(map[string]bool, len(owners))
		for _, o := range owners {
			names[o.appName] = true
		}
		if len(names) < 2 {
			continue
		}
		list := make([]string, 0, len(names))
		for n := range names {
			list = append(list, n)
		}
		sort.Strings(list)
		warnings = append(warnings, fmt.Sprintf(
			"app_id %d is used by more than one logical app (%s) — each shares the same GitHub rate-limit bucket; this is allowed but may be unintentional",
			appID, strings.Join(list, ", ")))
	}
	sort.Strings(warnings)
	return warnings
}

func validateRegistryAuth(prefix string, auth RegistryAuthConfig) error {
	if auth.Mode == "" {
		if auth.Username != "" || auth.PasswordFile != "" || auth.PasswordEnv != "" {
			return fmt.Errorf("%s.registry.auth.mode is required when registry auth fields are set", prefix)
		}
		return nil
	}
	if auth.Mode != "basic" {
		return fmt.Errorf("%s.registry.auth.mode must be %q (got %q)", prefix, "basic", auth.Mode)
	}
	if auth.Username == "" {
		return fmt.Errorf("%s.registry.auth.username is required for basic auth", prefix)
	}
	hasPasswordFile := auth.PasswordFile != ""
	hasPasswordEnv := auth.PasswordEnv != ""
	if hasPasswordFile == hasPasswordEnv {
		return fmt.Errorf("%s.registry.auth must set exactly one of password_file or password_env for basic auth", prefix)
	}
	return nil
}

func (s *Settings) EffectiveBundles() []BundleConfig {
	out := make([]BundleConfig, len(s.Bundles))
	copy(out, s.Bundles)
	return out
}

// RedisURL returns the JTI Redis URL.
func (s *Settings) RedisURL() string {
	return s.JTI.RedisURL
}

// DefaultAppName returns the name of the single configured app, or empty if
// multiple apps are configured.
func (s *Settings) DefaultAppName() string {
	if len(s.Apps) == 1 {
		for name := range s.Apps {
			return name
		}
	}
	return ""
}

// AppNames returns all configured app names.
func (s *Settings) AppNames() []string {
	names := make([]string, 0, len(s.Apps))
	for name := range s.Apps {
		names = append(names, name)
	}
	return names
}

// AllowedIssuers returns the OIDC allowed issuers list.
func (s *Settings) AllowedIssuers() []string {
	return s.OIDC.AllowedIssuers
}

// RequiredAudience returns the server-wide required audience (empty if unset).
func (s *Settings) RequiredAudience() string {
	return s.OIDC.RequiredAudience
}

// GitHubIssuers returns the declared GitHub issuers. Call it on validated
// settings, where every issuer has a known instance.
func (s *Settings) GitHubIssuers() []oidc.GitHubIssuer {
	issuers := make([]oidc.GitHubIssuer, 0, len(s.OIDC.GitHubIssuers))
	for _, declared := range s.OIDC.GitHubIssuers {
		instance, _ := oidc.GitHubIssuerInstance(declared.Issuer)
		issuers = append(issuers, oidc.GitHubIssuer{Issuer: declared.Issuer, Instance: instance, Apps: declared.Apps})
	}
	return issuers
}

// RequireImmutableSubjectClaims reports whether GitHub.com Actions subjects
// must carry immutable owner and repository IDs in their repo segment.
func (s *Settings) RequireImmutableSubjectClaims() bool {
	return s.OIDC.RequireImmutableSubjectClaims
}

// GetApp returns the AppConfig for the given name.
func (s *Settings) GetApp(name string) (AppConfig, bool) {
	app, ok := s.Apps[name]
	return app, ok
}

// normalizeInstances ensures every app's Instances list is populated,
// synthesizing a single-element pool from the legacy flat fields when
// Instances wasn't set in YAML/env. It also fills in the default instance
// name (app_id, stringified) and default rotation settings. After this
// runs, every downstream consumer — parsePrivateKeys and everything in
// internal/server/internal/github beyond it — only ever sees the general
// N-instance shape; no parallel single/multi code paths propagate further.
//
// Must run after Validate() (which needs to distinguish the flat form from
// the pooled form to enforce mutual exclusion) and before parsePrivateKeys.
func (s *Settings) normalizeInstances() {
	for name, app := range s.Apps {
		if len(app.Instances) == 0 {
			app.Instances = []AppInstanceConfig{{
				AppID:          app.AppID,
				PrivateKey:     app.PrivateKey,
				PrivateKeyPath: app.PrivateKeyPath,
				Signer:         app.Signer,
			}}
		}
		for i := range app.Instances {
			if app.Instances[i].Name == "" {
				app.Instances[i].Name = strconv.FormatInt(app.Instances[i].AppID, 10)
			}
		}
		if app.Rotation.Strategy == "" {
			app.Rotation.Strategy = "round_robin"
		}
		if app.Rotation.MaxAttempts == 0 {
			app.Rotation.MaxAttempts = len(app.Instances)
			if app.Rotation.MaxAttempts > 3 {
				app.Rotation.MaxAttempts = 3
			}
		}
		s.Apps[name] = app
	}
}

// parsePrivateKeys parses PEM-encoded private keys for every instance of
// every app that holds one. Must run after normalizeInstances, which
// guarantees Instances is populated for every app regardless of whether it
// was configured via the legacy flat fields or the instances: list. An
// instance with a signer has no key to parse: its key stays in the vault.
func (s *Settings) parsePrivateKeys() error {
	for name, app := range s.Apps {
		for i := range app.Instances {
			inst := &app.Instances[i]
			if inst.Signer.IsSet() {
				continue
			}

			field, pemData := "private_key", []byte(inst.PrivateKey)
			if inst.PrivateKey == "" {
				field = "private_key_path"
				data, err := os.ReadFile(inst.PrivateKeyPath)
				if err != nil {
					return fmt.Errorf("app %q instance %q: reading private key file: %w", name, inst.Name, err)
				}
				pemData = data
			}

			// go-ghkit takes the key as GitHub generates it and nothing else:
			// one PEM block, no headers, PKCS #1 or PKCS #8, RSA of 2048 bits
			// or more. Its errors hold no key material.
			pemSigner, err := ghkit.NewPEMSigner(pemData)
			if err != nil {
				return fmt.Errorf("app %q instance %q: %s: %w: use the .pem file GitHub generated for the App", name, inst.Name, field, err)
			}
			inst.PEMSigner = pemSigner
		}
		s.Apps[name] = app
	}
	return nil
}

// applyEnvOverrides applies GITHUBSTS_* environment variable overrides.
func applyEnvOverrides(cfg *Settings) error {
	if v, ok := os.LookupEnv("GITHUBSTS_BUNDLE_ENFORCEMENT"); ok {
		cfg.BundleEnforcement = v
	}

	// Server
	if v := os.Getenv("GITHUBSTS_SERVER_HOST"); v != "" {
		cfg.Server.Host = v
	}
	if err := envInt("GITHUBSTS_SERVER_PORT", &cfg.Server.Port); err != nil {
		return err
	}
	if v := os.Getenv("GITHUBSTS_SERVER_LOG_LEVEL"); v != "" {
		cfg.Server.LogLevel = v
	}
	if err := envBool("GITHUBSTS_SERVER_SUPPRESS_HEALTH_LOGS", &cfg.Server.SuppressHealthLogs); err != nil {
		return err
	}
	if err := envDuration("GITHUBSTS_SERVER_SHUTDOWN_TIMEOUT", &cfg.Server.ShutdownTimeout); err != nil {
		return err
	}
	if err := envBool("GITHUBSTS_SERVER_TRUST_FORWARDED_HEADERS", &cfg.Server.TrustForwardedHeaders); err != nil {
		return err
	}
	if v := os.Getenv("GITHUBSTS_SERVER_TLS_CERT_FILE"); v != "" {
		cfg.Server.TLS.CertFile = v
	}
	if v := os.Getenv("GITHUBSTS_SERVER_TLS_KEY_FILE"); v != "" {
		cfg.Server.TLS.KeyFile = v
	}
	if v := os.Getenv("GITHUBSTS_SERVER_TLS_CLIENT_CA_FILE"); v != "" {
		cfg.Server.TLS.ClientCAFile = v
	}
	if v := os.Getenv("GITHUBSTS_SERVER_TLS_MIN_VERSION"); v != "" {
		cfg.Server.TLS.MinVersion = v
	}
	if v := os.Getenv("GITHUBSTS_SERVER_TLS_CIPHER_SUITES"); v != "" {
		if suites := parseCommaSeparated(v); len(suites) > 0 {
			cfg.Server.TLS.CipherSuites = suites
		}
	}
	if err := envDuration("GITHUBSTS_SERVER_TLS_RELOAD_INTERVAL", &cfg.Server.TLS.ReloadInterval); err != nil {
		return err
	}

	// OIDC
	if v, ok := os.LookupEnv("GITHUBSTS_OIDC_ALLOWED_ISSUERS"); ok {
		cfg.OIDC.AllowedIssuers = parseCommaSeparated(v)
	}
	if v := os.Getenv("GITHUBSTS_OIDC_REQUIRED_AUDIENCE"); v != "" {
		cfg.OIDC.RequiredAudience = v
	}
	if err := envBool("GITHUBSTS_OIDC_REQUIRE_IMMUTABLE_SUBJECT_CLAIMS", &cfg.OIDC.RequireImmutableSubjectClaims); err != nil {
		return err
	}

	// JTI
	if v := os.Getenv("GITHUBSTS_JTI_BACKEND"); v != "" {
		cfg.JTI.Backend = v
	}
	if v := os.Getenv("GITHUBSTS_JTI_REDIS_URL"); v != "" {
		cfg.JTI.RedisURL = v
	}
	if err := envDuration("GITHUBSTS_JTI_TTL", &cfg.JTI.TTL); err != nil {
		return err
	}

	// Policy
	if v := os.Getenv("GITHUBSTS_POLICY_BASE_PATH"); v != "" {
		cfg.Policy.BasePath = v
	}
	if err := envDuration("GITHUBSTS_POLICY_CACHE_TTL", &cfg.Policy.CacheTTL); err != nil {
		return err
	}

	// Audit
	if err := envBool("GITHUBSTS_AUDIT_FILE_ENABLED", &cfg.Audit.FileEnabled); err != nil {
		return err
	}
	if v := os.Getenv("GITHUBSTS_AUDIT_FILE_PATH"); v != "" {
		cfg.Audit.FilePath = v
	}
	if err := envInt("GITHUBSTS_AUDIT_BUFFER_SIZE", &cfg.Audit.BufferSize); err != nil {
		return err
	}

	// Health
	if v := os.Getenv("GITHUBSTS_HEALTH_AUTH_TOKEN"); v != "" {
		cfg.Health.AuthToken = v
	}

	// Metrics
	if v := os.Getenv("GITHUBSTS_METRICS_AUTH_TOKEN"); v != "" {
		cfg.Metrics.AuthToken = v
	}
	if err := envBool("GITHUBSTS_METRICS_ENABLED", &cfg.Metrics.Enabled); err != nil {
		return err
	}
	if err := envBool("GITHUBSTS_METRICS_RATE_LIMIT_POLL_ENABLED", &cfg.Metrics.RateLimitPollEnabled); err != nil {
		return err
	}
	if err := envDuration("GITHUBSTS_METRICS_RATE_LIMIT_POLL_INTERVAL", &cfg.Metrics.RateLimitPollInterval); err != nil {
		return err
	}
	if err := envDuration("GITHUBSTS_METRICS_RATE_LIMIT_POLL_FORCE_COUNTED_INTERVAL", &cfg.Metrics.RateLimitPollForceCountedInterval); err != nil {
		return err
	}
	if err := envBool("GITHUBSTS_METRICS_REACHABILITY_PROBE_ENABLED", &cfg.Metrics.ReachabilityProbeEnabled); err != nil {
		return err
	}
	if err := envDuration("GITHUBSTS_METRICS_REACHABILITY_PROBE_INTERVAL", &cfg.Metrics.ReachabilityProbeInterval); err != nil {
		return err
	}

	// Tracing
	if err := envBool("GITHUBSTS_TRACING_ENABLED", &cfg.Tracing.Enabled); err != nil {
		return err
	}
	if v := os.Getenv("GITHUBSTS_TRACING_ENDPOINT"); v != "" {
		cfg.Tracing.Endpoint = v
	}
	if v := os.Getenv("GITHUBSTS_TRACING_PROTOCOL"); v != "" {
		cfg.Tracing.Protocol = v
	}
	if err := envBool("GITHUBSTS_TRACING_INSECURE", &cfg.Tracing.Insecure); err != nil {
		return err
	}
	if err := envFloat64("GITHUBSTS_TRACING_SAMPLE_RATIO", &cfg.Tracing.SampleRatio); err != nil {
		return err
	}
	if err := envDuration("GITHUBSTS_TRACING_TIMEOUT", &cfg.Tracing.Timeout); err != nil {
		return err
	}
	if v := os.Getenv("GITHUBSTS_TRACING_SERVICE_NAME"); v != "" {
		cfg.Tracing.ServiceName = v
	}
	if v := os.Getenv("GITHUBSTS_TRACING_ENVIRONMENT"); v != "" {
		cfg.Tracing.Environment = v
	}

	// Rate limit
	if err := envBool("GITHUBSTS_RATE_LIMIT_ENABLED", &cfg.RateLimit.Enabled); err != nil {
		return err
	}
	if err := envFloat64("GITHUBSTS_RATE_LIMIT_RATE", &cfg.RateLimit.Rate); err != nil {
		return err
	}
	if err := envInt("GITHUBSTS_RATE_LIMIT_BURST", &cfg.RateLimit.Burst); err != nil {
		return err
	}
	if v, ok := os.LookupEnv("GITHUBSTS_RATE_LIMIT_EXEMPT_CIDRS"); ok {
		cfg.RateLimit.ExemptCIDRs = parseCommaSeparated(v)
	}

	// Per-app env vars
	for name, app := range cfg.Apps {
		upper := strings.ToUpper(strings.ReplaceAll(name, "-", "_"))
		if err := envInt64("GITHUBSTS_APP_"+upper+"_APP_ID", &app.AppID); err != nil {
			return err
		}
		if v := os.Getenv("GITHUBSTS_APP_" + upper + "_PRIVATE_KEY"); v != "" {
			app.PrivateKey = v
		}
		if v := os.Getenv("GITHUBSTS_APP_" + upper + "_PRIVATE_KEY_PATH"); v != "" {
			app.PrivateKeyPath = v
		}
		if v := os.Getenv("GITHUBSTS_APP_" + upper + "_SIGNER_CLOUD_IDENTITY"); v != "" {
			app.Signer.CloudIdentity = v
		}
		if v := os.Getenv("GITHUBSTS_APP_" + upper + "_SIGNER_KEY_ID"); v != "" {
			app.Signer.KeyID = v
		}
		if v := os.Getenv("GITHUBSTS_APP_" + upper + "_ORG_POLICY_REPO"); v != "" {
			app.OrgPolicyRepo = v
		}
		if v := os.Getenv("GITHUBSTS_APP_" + upper + "_POLICY_RESOLUTION"); v != "" {
			app.PolicyResolution = policy.Resolution(v)
		}

		if v := os.Getenv("GITHUBSTS_APP_" + upper + "_ROTATION_STRATEGY"); v != "" {
			app.Rotation.Strategy = v
		}
		if err := envFloat64("GITHUBSTS_APP_"+upper+"_ROTATION_MIN_REMAINING_PCT", &app.Rotation.MinRemainingPct); err != nil {
			return err
		}
		if err := envInt("GITHUBSTS_APP_"+upper+"_ROTATION_MAX_ATTEMPTS", &app.Rotation.MaxAttempts); err != nil {
			return err
		}

		// Indexed instance overrides: GITHUBSTS_APP_{NAME}_INSTANCE_{N}_*,
		// 1-based and contiguous — stop at the first index where none of the
		// six fields is set.
		for i := 1; ; i++ {
			prefix := fmt.Sprintf("GITHUBSTS_APP_%s_INSTANCE_%d_", upper, i)
			appIDStr := os.Getenv(prefix + "APP_ID")
			privKey := os.Getenv(prefix + "PRIVATE_KEY")
			privKeyPath := os.Getenv(prefix + "PRIVATE_KEY_PATH")
			signerCloudIdentity := os.Getenv(prefix + "SIGNER_CLOUD_IDENTITY")
			signerKeyID := os.Getenv(prefix + "SIGNER_KEY_ID")
			instName := os.Getenv(prefix + "NAME")
			if appIDStr == "" && privKey == "" && privKeyPath == "" && signerCloudIdentity == "" && signerKeyID == "" && instName == "" {
				break
			}
			for len(app.Instances) < i {
				app.Instances = append(app.Instances, AppInstanceConfig{})
			}
			inst := &app.Instances[i-1]
			if appIDStr != "" {
				n, err := strconv.ParseInt(appIDStr, 10, 64)
				if err != nil {
					return fmt.Errorf("%sAPP_ID must be an integer: %w", prefix, err)
				}
				inst.AppID = n
			}
			if privKey != "" {
				inst.PrivateKey = privKey
			}
			if privKeyPath != "" {
				inst.PrivateKeyPath = privKeyPath
			}
			if signerCloudIdentity != "" {
				inst.Signer.CloudIdentity = signerCloudIdentity
			}
			if signerKeyID != "" {
				inst.Signer.KeyID = signerKeyID
			}
			if instName != "" {
				inst.Name = instName
			}
		}

		cfg.Apps[name] = app
	}

	return nil
}

func envBool(name string, target *bool) error {
	value, ok := os.LookupEnv(name)
	if !ok {
		return nil
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return fmt.Errorf("%s must be a boolean: %w", name, err)
	}
	*target = parsed
	return nil
}

func envInt(name string, target *int) error {
	value, ok := os.LookupEnv(name)
	if !ok {
		return nil
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return fmt.Errorf("%s must be an integer: %w", name, err)
	}
	*target = parsed
	return nil
}

func envInt64(name string, target *int64) error {
	value, ok := os.LookupEnv(name)
	if !ok {
		return nil
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return fmt.Errorf("%s must be an integer: %w", name, err)
	}
	*target = parsed
	return nil
}

func envFloat64(name string, target *float64) error {
	value, ok := os.LookupEnv(name)
	if !ok {
		return nil
	}
	parsed, err := strconv.ParseFloat(value, 64)
	if err != nil || math.IsNaN(parsed) || math.IsInf(parsed, 0) {
		if err == nil {
			err = fmt.Errorf("value must be finite")
		}
		return fmt.Errorf("%s must be a number: %w", name, err)
	}
	*target = parsed
	return nil
}

func envDuration(name string, target *time.Duration) error {
	value, ok := os.LookupEnv(name)
	if !ok {
		return nil
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return fmt.Errorf("%s must be a duration: %w", name, err)
	}
	*target = parsed
	return nil
}

// parseCommaSeparated splits a comma-separated string, trims whitespace, and
// discards empty entries.
func parseCommaSeparated(s string) []string {
	parts := strings.Split(s, ",")
	result := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			result = append(result, p)
		}
	}
	return result
}
