package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/depthmark/github-sts/internal/audit"
	"github.com/depthmark/github-sts/internal/config"
	"github.com/depthmark/github-sts/internal/github"
	"github.com/depthmark/github-sts/internal/handler"
	"github.com/depthmark/github-sts/internal/jti"
	"github.com/depthmark/github-sts/internal/oidc"
	"github.com/depthmark/github-sts/internal/policy"
	"github.com/depthmark/go-ghkit/azure"
	"github.com/depthmark/go-ghkit/vault"
	"github.com/golang-jwt/jwt/v5"
)

const (
	testTransitKeyID        = "transit-gh-apps/keys/checkout-1"
	testServiceAccountToken = "stand-in-service-account-token"
	testVaultToken          = "hvs.stand-in-vault-token"
)

// standInVault answers the two Vault endpoints a Transit signer uses, for
// role github-sts and key testTransitKeyID, and signs with key.
type standInVault struct {
	key *rsa.PrivateKey

	mu          sync.Mutex
	loginStatus int // answered instead of a token when not 0
	signStatus  int // answered instead of a signature when not 0
	logins      int
	signs       int
}

func (v *standInVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	v.mu.Lock()
	defer v.mu.Unlock()
	refuse := func(status int, message string) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{message}})
	}
	switch r.URL.Path {
	case "/v1/auth/kubernetes/login":
		v.logins++
		var body struct{ Role, JWT string }
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Role != "github-sts" || body.JWT != testServiceAccountToken {
			refuse(http.StatusBadRequest, "invalid role name")
			return
		}
		if v.loginStatus != 0 {
			refuse(v.loginStatus, "service account name not authorized")
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"client_token": testVaultToken, "lease_duration": 3600}})
	case "/v1/transit-gh-apps/sign/checkout-1":
		v.signs++
		if v.signStatus != 0 || r.Header.Get("X-Vault-Token") != testVaultToken {
			refuse(max(v.signStatus, http.StatusForbidden), "permission denied")
			return
		}
		var body struct {
			Input              string `json:"input"`
			Prehashed          bool   `json:"prehashed"`
			HashAlgorithm      string `json:"hash_algorithm"`
			SignatureAlgorithm string `json:"signature_algorithm"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || !body.Prehashed || body.HashAlgorithm != "sha2-256" || body.SignatureAlgorithm != "pkcs1v15" {
			refuse(http.StatusBadRequest, "unsupported signing parameters")
			return
		}
		digest, err := base64.StdEncoding.DecodeString(body.Input)
		if err != nil {
			refuse(http.StatusBadRequest, "input is not base64")
			return
		}
		sig, err := rsa.SignPKCS1v15(nil, v.key, crypto.SHA256, digest)
		if err != nil {
			refuse(http.StatusBadRequest, err.Error())
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"signature": "vault:v1:" + base64.StdEncoding.EncodeToString(sig)}})
	default:
		refuse(http.StatusNotFound, "no handler for route")
	}
}

func (v *standInVault) counts() (logins, signs int) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.logins, v.signs
}

// newStandInVault starts a stand-in Vault over TLS and returns it with the
// settings of a broker whose one App key it holds.
func newStandInVault(t *testing.T) (*standInVault, *config.Settings) {
	t.Helper()
	v := &standInVault{key: newTestRSAKey(t)}
	srv := httptest.NewTLSServer(v)
	t.Cleanup(srv.Close)

	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	cfg := settingsWithApps(map[string]config.AppConfig{
		"checkout": {Instances: []config.AppInstanceConfig{{
			Name:   "checkout-1",
			AppID:  1,
			Signer: config.SignerConfig{CloudIdentity: "homelab-vault", KeyID: testTransitKeyID},
		}}},
	})
	cfg.CloudIdentities = map[string]config.CloudIdentityConfig{
		"homelab-vault": {Vault: &config.VaultIdentityConfig{
			Address:    srv.URL,
			AuthMount:  "kubernetes",
			Role:       "github-sts",
			TokenFile:  writeTestFile(t, "token", testServiceAccountToken+"\n"),
			CACertFile: writeTestFile(t, "ca.pem", string(ca)),
		}},
	}
	return v, cfg
}

func writeTestFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("writing %s: %v", name, err)
	}
	return path
}

// checkNoSecret fails when text holds the service account token, the Vault
// token or a JWT.
func checkNoSecret(t *testing.T, where, text string) {
	t.Helper()
	for _, secret := range []string{testServiceAccountToken, testVaultToken, "eyJ"} {
		if strings.Contains(text, secret) {
			t.Errorf("%s holds the secret %q:\n%s", where, secret, text)
		}
	}
}

// standInGitHub answers what one exchange asks of GitHub. It accepts App
// calls only with a JWT of App 1 that verifies with appKey, as GitHub does.
func standInGitHub(t *testing.T, appKey *rsa.PublicKey) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/repos/") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": 1001, "name": "myrepo", "full_name": "myorg/myrepo",
				"owner": map[string]any{"login": "myorg", "id": 2002},
			})
			return
		}
		_, err := jwt.Parse(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "),
			func(*jwt.Token) (any, error) { return appKey, nil },
			jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer("1"), jwt.WithExpirationRequired())
		if err != nil {
			http.Error(w, `{"message":"A JSON web token could not be decoded"}`, http.StatusUnauthorized)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/access_tokens") {
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":       "ghs_signed_in_vault",
				"expires_at":  time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
				"permissions": map[string]string{"contents": "read", "metadata": "read"},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]int64{"id": 42})
	}))
	t.Cleanup(srv.Close)
	return srv
}

type fixedPolicy struct{ policy *policy.TrustPolicy }

func (p fixedPolicy) Load(context.Context, policy.LoadRequest) (*policy.TrustPolicy, error) {
	return p.policy, nil
}

type auditRecorder struct{ events []audit.Event }

func (a *auditRecorder) Log(event audit.Event) { a.events = append(a.events, event) }
func (a *auditRecorder) Close() error          { return nil }

// exchangeOnce sends one valid exchange request for App checkout, whose one
// instance authenticates with credential, and returns the response and all
// that was logged and audited.
func exchangeOnce(t *testing.T, credential *github.AppCredentialSource, apiURL string) (*httptest.ResponseRecorder, string) {
	t.Helper()
	oidc.ResetCacheForTesting()
	t.Cleanup(oidc.ResetCacheForTesting)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating the issuer's key: %v", err)
	}
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/jwks" {
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
				"kty": "RSA",
				"kid": "test-kid",
				"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
			}}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"jwks_uri": "http://" + r.Host + "/jwks"})
	}))
	t.Cleanup(issuer.Close)

	const subject = "repo:myorg/myrepo:ref:refs/heads/main"
	now := time.Now()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": issuer.URL, "sub": subject, "aud": "test-audience", "jti": "vault-signer",
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	})
	token.Header["kid"] = "test-kid"
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatalf("signing the OIDC token: %v", err)
	}

	pool := github.NewAppPool("checkout",
		[]github.PoolMember{{Instance: "checkout-1", Provider: github.NewAppTokenProvider(credential, apiURL, nil)}},
		"round_robin", 0, 1, nil)
	var logs bytes.Buffer
	recorder := &auditRecorder{}
	h := handler.NewExchangeHandler(
		jti.NewInMemoryCache(time.Minute),
		fixedPolicy{&policy.TrustPolicy{
			Issuer: issuer.URL, Audience: "test-audience", Subject: subject,
			Permissions: map[string]string{"contents": "read"},
		}},
		map[string]github.ExchangeApp{"checkout": pool},
		[]string{issuer.URL}, "", false, recorder,
		slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})), false, nil,
	)
	req := httptest.NewRequest(http.MethodGet, "/sts/exchange?scope=myorg/myrepo&identity=ci&app=checkout", nil)
	req.Header.Set("Authorization", "Bearer "+signed)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w, fmt.Sprintf("%s%+v", logs.String(), recorder.events)
}

// TestExchange_SignsTheAppJWTInVault runs an exchange on a broker whose only
// App key is in Vault Transit, opened as New opens it: GitHub accepts the App
// JWT, so Vault's signature verifies with the key's public half.
func TestExchange_SignsTheAppJWTInVault(t *testing.T) {
	v, cfg := newStandInVault(t)
	gh := standInGitHub(t, &v.key.PublicKey)
	var startup bytes.Buffer
	credentials, err := openAppCredentials(cfg, slog.New(slog.NewJSONHandler(&startup, nil)), newKeyOpener(cfg.CloudIdentities), gh.URL)
	if err != nil {
		t.Fatalf("openAppCredentials: %v", err)
	}
	for _, want := range []string{`"signer_provider":"vault"`, `"signer_cloud_identity":"homelab-vault"`, `"signer_key_id":"` + testTransitKeyID + `"`} {
		if !strings.Contains(startup.String(), want) {
			t.Errorf("startup log does not contain %s:\n%s", want, startup.String())
		}
	}

	w, logged := exchangeOnce(t, credentials[appInstance{app: "checkout", instance: "checkout-1"}], gh.URL)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "ghs_signed_in_vault") {
		t.Fatalf("status = %d, body = %s; want 200 with the token GitHub minted\n%s", w.Code, w.Body.String(), logged)
	}
	if logins, signs := v.counts(); logins != 1 || signs != 1 {
		t.Errorf("Vault saw %d logins and %d signatures, want 1 of each: the exchange reuses the JWT signed at startup", logins, signs)
	}
	checkNoSecret(t, "a log line", startup.String()+logged)
}

// TestExchange_VaultRefusalIsAnUpstreamError opens the key but skips the
// startup signature, as when Vault starts refusing after the broker started.
func TestExchange_VaultRefusalIsAnUpstreamError(t *testing.T) {
	tests := []struct {
		name   string
		refuse func(*standInVault)
		want   string
	}{
		{name: "login", refuse: func(v *standInVault) { v.loginStatus = http.StatusForbidden }, want: "service account name not authorized"},
		{name: "signature", refuse: func(v *standInVault) { v.signStatus = http.StatusForbidden }, want: "permission denied"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, cfg := newStandInVault(t)
			tt.refuse(v)
			gh := standInGitHub(t, &v.key.PublicKey)
			key, err := newKeyOpener(cfg.CloudIdentities)(cfg.Apps["checkout"].Instances[0])
			if err != nil {
				t.Fatalf("opening the key: %v", err)
			}
			credential, err := github.NewAppCredentialSource("checkout", "checkout-1", 1, key, gh.URL)
			if err != nil {
				t.Fatalf("NewAppCredentialSource: %v", err)
			}

			w, logged := exchangeOnce(t, credential, gh.URL)
			var resp handler.ErrorResponse
			if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
				t.Fatalf("decoding the response: %v", err)
			}
			if w.Code != http.StatusBadGateway || resp.Code != handler.CodeUpstream || resp.TraceID == "" {
				t.Fatalf("status = %d, response = %+v; want 502 %s with a trace_id", w.Code, resp, handler.CodeUpstream)
			}
			if strings.Contains(w.Body.String(), tt.want) {
				t.Errorf("the response tells the caller why Vault refused: %s", w.Body.String())
			}
			for _, want := range []string{"checkout-1", tt.want} {
				if !strings.Contains(logged, want) {
					t.Errorf("logs and audit do not contain %q:\n%s", want, logged)
				}
			}
			checkNoSecret(t, "the response, a log line or the audit record", w.Body.String()+logged)
		})
	}
}

// TestOpenAppCredentials_VaultRefuses checks that a key Vault will not sign
// with stops startup, with an error an operator can act on.
func TestOpenAppCredentials_VaultRefuses(t *testing.T) {
	tests := []struct {
		name   string
		change func(*standInVault, *config.VaultIdentityConfig)
		want   string
	}{
		{name: "the login", change: func(v *standInVault, _ *config.VaultIdentityConfig) { v.loginStatus = http.StatusForbidden }, want: "vault refused the Kubernetes login"},
		{name: "the signature", change: func(v *standInVault, _ *config.VaultIdentityConfig) { v.signStatus = http.StatusForbidden }, want: "vault refused to sign"},
		{name: "a role it does not know", change: func(_ *standInVault, i *config.VaultIdentityConfig) { i.Role = "other" }, want: "vault refused the Kubernetes login"},
		{name: "a token file that is not there", change: func(_ *standInVault, i *config.VaultIdentityConfig) { i.TokenFile += "-missing" }, want: "reading the service account token"},
		{name: "a certificate the system does not trust", change: func(_ *standInVault, i *config.VaultIdentityConfig) { i.CACertFile = "" }, want: "certificate"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, cfg := newStandInVault(t)
			tt.change(v, cfg.CloudIdentities["homelab-vault"].Vault)
			_, err := openAppCredentials(cfg, discardLogger(), newKeyOpener(cfg.CloudIdentities), testAPIURL)
			if err == nil {
				t.Fatal("openAppCredentials succeeded, want an error")
			}
			for _, want := range []string{`app "checkout" instance "checkout-1"`, `signer.key_id "` + testTransitKeyID + `" cannot sign`, tt.want} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not contain %q", err, want)
				}
			}
			checkNoSecret(t, "the error", err.Error())
		})
	}
}

// TestKeyOpener_OpensAzureAndVaultSideBySide opens one key of each cloud
// through one opener: a broker can move its Apps from one to the other one
// at a time.
func TestKeyOpener_OpensAzureAndVaultSideBySide(t *testing.T) {
	t.Setenv(azure.FederatedTokenFileEnv, writeTokenFile(t))
	identities := testIdentities(testClientID, testTenantID)
	identities["homelab-vault"] = config.CloudIdentityConfig{Vault: testVaultIdentity()}
	open := newKeyOpener(identities)

	azureKey, err := open(config.AppInstanceConfig{AppID: 1, Signer: config.SignerConfig{CloudIdentity: "vault-one", KeyID: testVaultKeyID}})
	if err != nil {
		t.Fatalf("opening the Azure key: %v", err)
	}
	if _, ok := azureKey.(*azure.Key); !ok {
		t.Errorf("Azure key = %T, want *azure.Key", azureKey)
	}
	transitKey, err := open(config.AppInstanceConfig{AppID: 2, Signer: config.SignerConfig{CloudIdentity: "homelab-vault", KeyID: testTransitKeyID}})
	if err != nil {
		t.Fatalf("opening the Vault key: %v", err)
	}
	if _, ok := transitKey.(*vault.Key); !ok {
		t.Errorf("Vault key = %T, want *vault.Key", transitKey)
	}
}

func testVaultIdentity() *config.VaultIdentityConfig {
	return &config.VaultIdentityConfig{
		Address:   "https://vault.example.com:8200",
		AuthMount: "kubernetes",
		Role:      "github-sts",
		TokenFile: "/var/run/secrets/github-sts-vault/token",
	}
}

func TestKeyOpener_VaultRejected(t *testing.T) {
	tests := []struct {
		name   string
		keyID  string
		change func(*config.VaultIdentityConfig)
		want   string
	}{
		{name: "a bare key name", keyID: "checkout-1", want: "<mount>/keys/<name>"},
		{name: "the sign path", keyID: "transit/sign/checkout-1", want: "<mount>/keys/<name>"},
		{name: "no mount", keyID: "/keys/checkout-1", want: "Transit mount"},
		{name: "no key name", keyID: "transit/keys/", want: "Transit key name"},
		{name: "a leading slash", keyID: "/transit/keys/checkout-1", want: "Transit mount"},
		{name: "a key version", keyID: "transit/keys/checkout-1/2", want: "Transit key name"},
		{name: "an Azure key URL", keyID: testVaultKeyID, want: "Transit mount"},
		{name: "an address with a path", change: func(i *config.VaultIdentityConfig) { i.Address += "/v1" }, want: "address"},
		{name: "an auth mount with its prefix's slash", change: func(i *config.VaultIdentityConfig) { i.AuthMount = "/kubernetes" }, want: "auth mount"},
		{name: "a role with a slash", change: func(i *config.VaultIdentityConfig) { i.Role = "team/github-sts" }, want: "role"},
		{name: "a certificate file that is not there", change: func(i *config.VaultIdentityConfig) { i.CACertFile = "/nonexistent/ca.pem" }, want: "CACertFile"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			identity := testVaultIdentity()
			if tt.change != nil {
				tt.change(identity)
			}
			keyID := tt.keyID
			if keyID == "" {
				keyID = testTransitKeyID
			}
			_, err := newKeyOpener(map[string]config.CloudIdentityConfig{"homelab-vault": {Vault: identity}})(config.AppInstanceConfig{
				AppID:  1,
				Signer: config.SignerConfig{CloudIdentity: "homelab-vault", KeyID: keyID},
			})
			if err == nil {
				t.Fatal("opening succeeded, want an error")
			}
			if !strings.HasPrefix(err.Error(), "signer") || !strings.Contains(err.Error(), "key_id") || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error %q, want it to start with signer, name key_id and contain %q", err, tt.want)
			}
		})
	}
}

func TestSplitTransitKeyID(t *testing.T) {
	tests := []struct{ keyID, mount, name string }{
		{keyID: "transit/keys/checkout", mount: "transit", name: "checkout"},
		{keyID: "teams/platform/transit/keys/checkout", mount: "teams/platform/transit", name: "checkout"},
		{keyID: "github/keys/transit/keys/checkout", mount: "github/keys/transit", name: "checkout"},
	}
	for _, tt := range tests {
		t.Run(tt.keyID, func(t *testing.T) {
			mount, name, err := splitTransitKeyID(tt.keyID)
			if err != nil || mount != tt.mount || name != tt.name {
				t.Fatalf("splitTransitKeyID = %q, %q, %v; want %q, %q", mount, name, err, tt.mount, tt.name)
			}
		})
	}
}
