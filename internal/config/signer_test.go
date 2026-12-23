package config

import (
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	testKeyID    = "https://example.vault.azure.net/keys/github-app"
	testClientA  = "11111111-1111-1111-1111-111111111111"
	testClientB  = "22222222-2222-2222-2222-222222222222"
	testTenantID = "33333333-3333-3333-3333-333333333333"
)

// testIdentities defines the two cloud identities the signer tests name.
const testIdentities = `
cloud_identities:
  vault-one:
    azure:
      client_id: "` + testClientA + `"
      tenant_id: "` + testTenantID + `"
  vault-two:
    azure:
      client_id: "` + testClientB + `"
      tenant_id: "` + testTenantID + `"
`

// signerYAML wraps an apps block and any top-level blocks in the smallest
// configuration Load accepts.
func signerYAML(apps string, extra ...string) string {
	return `
bundle_enforcement: optional
apps:
` + apps + `
oidc:
  allowed_issuers:
    - "https://token.actions.githubusercontent.com"
` + strings.Join(extra, "\n")
}

// oneIdentity defines only vault-one, for tests whose keys all sign as it.
const oneIdentity = `
cloud_identities:
  vault-one:
    azure:
      client_id: "` + testClientA + `"
      tenant_id: "` + testTenantID + `"
`

func TestLoad_SignerFlatForm(t *testing.T) {
	cfg, err := Load(writeTestConfig(t, signerYAML(`
  default:
    app_id: 123456
    signer:
      cloud_identity: vault-one
      key_id: "`+testKeyID+`"
`, oneIdentity)))
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	inst := cfg.Apps["default"].Instances[0]
	if inst.Signer.CloudIdentity != "vault-one" || inst.Signer.KeyID != testKeyID {
		t.Errorf("Instances[0].Signer = %+v, want the flat signer", inst.Signer)
	}
	if inst.PEMSigner != nil {
		t.Error("an instance with a signer must hold no parsed private key")
	}
	if inst.Name != "123456" {
		t.Errorf("Instances[0].Name = %q, want the app_id", inst.Name)
	}
}

// TestLoad_SignerCloudIdentities checks that each key keeps the identity it
// names, in the flat form and per instance, and that each identity keeps its
// Azure fields and maps to the Azure provider.
func TestLoad_SignerCloudIdentities(t *testing.T) {
	cfg, err := Load(writeTestConfig(t, signerYAML(`
  default:
    app_id: 123456
    signer:
      cloud_identity: vault-one
      key_id: "https://one.vault.azure.net/keys/default"
  checkout:
    instances:
      - name: checkout-1
        app_id: 111111
        signer:
          cloud_identity: vault-two
          key_id: "https://two.vault.azure.net/keys/checkout-1"
      - name: checkout-2
        app_id: 222222
        signer:
          cloud_identity: vault-one
          key_id: "https://one.vault.azure.net/keys/checkout-2"
`, testIdentities)))
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	for _, tt := range []struct {
		app      string
		i        int
		identity string
	}{
		{"default", 0, "vault-one"},
		{"checkout", 0, "vault-two"},
		{"checkout", 1, "vault-one"},
	} {
		inst := cfg.Apps[tt.app].Instances[tt.i]
		if inst.Signer.CloudIdentity != tt.identity || inst.PEMSigner != nil {
			t.Errorf("%s instance %d: Signer %+v, PEM signer %v; want identity %q and no key", tt.app, tt.i, inst.Signer, inst.PEMSigner != nil, tt.identity)
		}
	}
	two := cfg.CloudIdentities["vault-two"]
	if two.Azure == nil || two.Azure.ClientID != testClientB || two.Azure.TenantID != testTenantID {
		t.Errorf("cloud_identities.vault-two = %+v, want its client and tenant IDs", two.Azure)
	}
	if got := two.Provider(); got != "azure" {
		t.Errorf("Provider() = %q, want azure", got)
	}
}

func TestLoad_SignerRejected(t *testing.T) {
	keyPath := writeTestKey(t)
	tests := []struct {
		name  string
		apps  string
		extra string
		want  []string
	}{
		{
			name: "no key source",
			apps: `
  default:
    app_id: 1
`,
			want: []string{`app "default"`, "one of private_key, private_key_path or signer is required"},
		},
		{
			name: "signer and a PEM path",
			apps: `
  default:
    app_id: 1
    private_key_path: "` + keyPath + `"
    signer:
      cloud_identity: vault-one
      key_id: "` + testKeyID + `"
`,
			extra: oneIdentity,
			want:  []string{`app "default"`, "private_key_path and signer are mutually exclusive"},
		},
		{
			name: "signer and a PEM on an instance",
			apps: `
  checkout:
    instances:
      - name: checkout-1
        app_id: 1
        private_key: "inline"
        signer:
          cloud_identity: vault-one
          key_id: "` + testKeyID + `"
`,
			extra: oneIdentity,
			want:  []string{`app "checkout": instance checkout-1`, "private_key and signer are mutually exclusive"},
		},
		{
			name: "no cloud identity",
			apps: `
  default:
    app_id: 1
    signer:
      key_id: "` + testKeyID + `"
`,
			extra: oneIdentity,
			want:  []string{`app "default"`, "signer.cloud_identity is required"},
		},
		{
			name: "no key identifier",
			apps: `
  default:
    app_id: 1
    signer:
      cloud_identity: vault-one
`,
			extra: oneIdentity,
			want:  []string{`app "default"`, "signer.key_id is required"},
		},
		{
			name: "the provider field of 0018",
			apps: `
  default:
    app_id: 1
    signer:
      provider: azure
      key_id: "` + testKeyID + `"
`,
			want: []string{"provider"},
		},
		{
			name: "an undefined cloud identity",
			apps: `
  checkout:
    instances:
      - name: checkout-1
        app_id: 1
        signer:
          cloud_identity: vault-three
          key_id: "` + testKeyID + `"
`,
			extra: oneIdentity,
			want:  []string{`app "checkout": instance checkout-1`, `signer.cloud_identity "vault-three" is not defined`, "defined: vault-one"},
		},
		{
			name: "a cloud identity with no cloud_identities",
			apps: `
  default:
    app_id: 1
    signer:
      cloud_identity: vault-one
      key_id: "` + testKeyID + `"
`,
			want: []string{`app "default"`, `"vault-one" is not defined`, "cloud_identities is empty"},
		},
		{
			name: "an identity no signer names",
			apps: `
  default:
    app_id: 1
    signer:
      cloud_identity: vault-one
      key_id: "` + testKeyID + `"
`,
			extra: testIdentities,
			want:  []string{"cloud_identities.vault-two", "no signer names this identity"},
		},
		{
			name: "an identity beside PEM keys",
			apps: `
  default:
    app_id: 1
    private_key_path: "` + keyPath + `"
`,
			extra: oneIdentity,
			want:  []string{"cloud_identities.vault-one", "no signer names this identity"},
		},
		{
			name: "an identity with no cloud",
			apps: `
  default:
    app_id: 1
    signer:
      cloud_identity: vault-one
      key_id: "` + testKeyID + `"
`,
			extra: `
cloud_identities:
  vault-one: {}
`,
			want: []string{"cloud_identities.vault-one: one of azure or vault is required"},
		},
		{
			name: "an unknown cloud",
			apps: `
  default:
    app_id: 1
    signer:
      cloud_identity: vault-one
      key_id: "` + testKeyID + `"
`,
			extra: `
cloud_identities:
  vault-one:
    aws:
      role_arn: "arn:aws:iam::123456789012:role/github-sts"
`,
			want: []string{"aws"},
		},
		{
			name: "an Azure identity with no client ID",
			apps: `
  default:
    app_id: 1
    signer:
      cloud_identity: vault-one
      key_id: "` + testKeyID + `"
`,
			extra: `
cloud_identities:
  vault-one:
    azure:
      tenant_id: "` + testTenantID + `"
`,
			want: []string{"cloud_identities.vault-one.azure.client_id is required"},
		},
		{
			name: "an Azure identity with no tenant ID",
			apps: `
  default:
    app_id: 1
    signer:
      cloud_identity: vault-one
      key_id: "` + testKeyID + `"
`,
			extra: `
cloud_identities:
  vault-one:
    azure:
      client_id: "` + testClientA + `"
`,
			want: []string{"cloud_identities.vault-one.azure.tenant_id is required"},
		},
		{
			name: "an identity name with a space",
			apps: `
  default:
    app_id: 1
    signer:
      cloud_identity: "vault one"
      key_id: "` + testKeyID + `"
`,
			extra: `
cloud_identities:
  "vault one":
    azure:
      client_id: "` + testClientA + `"
      tenant_id: "` + testTenantID + `"
`,
			want: []string{`cloud_identities.vault one: name contains invalid characters`},
		},
		{
			name: "an identity name over the length limit",
			apps: `
  default:
    app_id: 1
    signer:
      cloud_identity: "` + strings.Repeat("v", 101) + `"
      key_id: "` + testKeyID + `"
`,
			extra: `
cloud_identities:
  "` + strings.Repeat("v", 101) + `":
    azure:
      client_id: "` + testClientA + `"
      tenant_id: "` + testTenantID + `"
`,
			want: []string{"name exceeds maximum length of 100"},
		},
		{
			name: "a client ID that is not a GUID",
			apps: `
  default:
    app_id: 1
    signer:
      cloud_identity: vault-one
      key_id: "` + testKeyID + `"
`,
			extra: `
cloud_identities:
  vault-one:
    azure:
      client_id: "id-github-sts-dev"
      tenant_id: "` + testTenantID + `"
`,
			want: []string{`cloud_identities.vault-one.azure.client_id "id-github-sts-dev" is not a GUID`, "client ID of the user-assigned managed identity"},
		},
		{
			name: "a tenant ID that is not a GUID",
			apps: `
  default:
    app_id: 1
    signer:
      cloud_identity: vault-one
      key_id: "` + testKeyID + `"
`,
			extra: `
cloud_identities:
  vault-one:
    azure:
      client_id: "` + testClientA + `"
      tenant_id: "stsexample.onmicrosoft.com"
`,
			want: []string{`cloud_identities.vault-one.azure.tenant_id "stsexample.onmicrosoft.com" is not a GUID`},
		},
		{
			name: "flat signer beside instances",
			apps: `
  checkout:
    signer:
      cloud_identity: vault-one
      key_id: "` + testKeyID + `"
    instances:
      - app_id: 1
        signer:
          cloud_identity: vault-one
          key_id: "` + testKeyID + `"
`,
			extra: oneIdentity,
			want:  []string{`app "checkout"`, "mutually exclusive"},
		},
		{
			name: "a vault key in one app and a PEM in another",
			apps: `
  deploy:
    app_id: 2
    private_key_path: "` + keyPath + `"
  release:
    app_id: 1
    signer:
      cloud_identity: vault-one
      key_id: "` + testKeyID + `"
`,
			extra: oneIdentity,
			want:  []string{"never a mix", `app "release" instance "1" uses signer`, `app "deploy" instance "2" uses private_key_path`},
		},
		{
			name: "a vault key and a PEM in one pool",
			apps: `
  checkout:
    instances:
      - name: checkout-1
        app_id: 1
        signer:
          cloud_identity: vault-one
          key_id: "` + testKeyID + `"
      - name: checkout-2
        app_id: 2
        private_key: "inline"
`,
			extra: oneIdentity,
			want:  []string{"never a mix", `instance "checkout-1" uses signer`, `instance "checkout-2" uses private_key`},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load(writeTestConfig(t, signerYAML(tt.apps, tt.extra)))
			if err == nil {
				t.Fatal("Load() succeeded, want an error")
			}
			for _, want := range tt.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not contain %q", err, want)
				}
			}
		})
	}
}

// testVaultFields are the fields of a complete Vault identity, by YAML key.
func testVaultFields() map[string]string {
	return map[string]string{
		"address":    "https://vault.example.com:8200",
		"auth_mount": "kubernetes",
		"role":       "github-sts",
		"token_file": "/var/run/secrets/github-sts-vault/token",
	}
}

// vaultYAML defines the cloud identity vault-one with a vault block that
// holds fields, and signs the App default as it.
func vaultYAML(fields map[string]string) string {
	block := "\ncloud_identities:\n  vault-one:\n    vault:\n"
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		block += "      " + name + ": " + strconv.Quote(fields[name]) + "\n"
	}
	return signerYAML(`
  default:
    app_id: 1
    signer:
      cloud_identity: vault-one
      key_id: transit/keys/github-app
`, block)
}

// TestLoad_VaultIdentity checks that a Vault identity keeps its fields and
// maps to the Vault provider, with and without a private certificate
// authority.
func TestLoad_VaultIdentity(t *testing.T) {
	for _, caFile := range []string{"", "/etc/github-sts/vault-ca.pem"} {
		t.Run("ca_cert_file "+strconv.Quote(caFile), func(t *testing.T) {
			fields := testVaultFields()
			if caFile != "" {
				fields["ca_cert_file"] = caFile
			}
			cfg, err := Load(writeTestConfig(t, vaultYAML(fields)))
			if err != nil {
				t.Fatalf("Load() error: %v", err)
			}
			identity := cfg.CloudIdentities["vault-one"]
			want := VaultIdentityConfig{
				Address:    "https://vault.example.com:8200",
				AuthMount:  "kubernetes",
				Role:       "github-sts",
				TokenFile:  "/var/run/secrets/github-sts-vault/token",
				CACertFile: caFile,
			}
			if identity.Vault == nil || *identity.Vault != want {
				t.Fatalf("cloud_identities.vault-one.vault = %+v, want %+v", identity.Vault, want)
			}
			if got := identity.Provider(); got != ProviderVault {
				t.Errorf("Provider() = %q, want %q", got, ProviderVault)
			}
			inst := cfg.Apps["default"].Instances[0]
			if inst.Signer.KeyID != "transit/keys/github-app" || inst.PEMSigner != nil {
				t.Errorf("Signer = %+v, PEM signer %v; want the Transit key and no private key", inst.Signer, inst.PEMSigner != nil)
			}
		})
	}
}

func TestLoad_VaultIdentityRejected(t *testing.T) {
	tests := []struct {
		name  string
		field string
		value string
		want  string
	}{
		{name: "no address", field: "address", want: "cloud_identities.vault-one.vault.address is required"},
		{name: "no auth mount", field: "auth_mount", want: "cloud_identities.vault-one.vault.auth_mount is required"},
		{name: "no role", field: "role", want: "cloud_identities.vault-one.vault.role is required"},
		{name: "no token file", field: "token_file", want: "cloud_identities.vault-one.vault.token_file is required"},
		{name: "a blank role", field: "role", value: " ", want: "cloud_identities.vault-one.vault.role is required"},
		{name: "plain http", field: "address", value: "http://vault.vault.svc.cluster.local:8200", want: `cloud_identities.vault-one.vault.address "http://vault.vault.svc.cluster.local:8200" must be an https URL`},
		{name: "no scheme", field: "address", value: "vault.example.com:8200", want: "must be an https URL"},
		{name: "no host", field: "address", value: "https://", want: "must be an https URL"},
		{name: "a Vault token", field: "token", value: "hvs.example", want: "field token not found"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fields := testVaultFields()
			delete(fields, tt.field)
			if tt.value != "" {
				fields[tt.field] = tt.value
			}
			_, err := Load(writeTestConfig(t, vaultYAML(fields)))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Load() error: %v, want one containing %q", err, tt.want)
			}
		})
	}
}

func TestLoad_CloudIdentityWithTwoClouds(t *testing.T) {
	yaml := vaultYAML(testVaultFields()) + `    azure:
      client_id: "` + testClientA + `"
      tenant_id: "` + testTenantID + `"
`
	_, err := Load(writeTestConfig(t, yaml))
	if want := "cloud_identities.vault-one: azure and vault are mutually exclusive"; err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("Load() error: %v, want one containing %q", err, want)
	}
}

// TestLoad_CloudIdentityGUIDInAnyCase checks that both IDs are accepted in
// upper case too, as Azure prints them in some places.
func TestLoad_CloudIdentityGUIDInAnyCase(t *testing.T) {
	cfg, err := Load(writeTestConfig(t, signerYAML(`
  default:
    app_id: 1
    signer:
      cloud_identity: vault-one
      key_id: "`+testKeyID+`"
`, `
cloud_identities:
  vault-one:
    azure:
      client_id: "`+strings.ToUpper(testClientA)+`"
      tenant_id: "AAAAAAAA-0000-4000-8000-0000000000FF"
`)))
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if got := cfg.CloudIdentities["vault-one"].Azure.TenantID; got != "AAAAAAAA-0000-4000-8000-0000000000FF" {
		t.Errorf("tenant_id = %q, want it kept as written", got)
	}
}

// TestLoad_CloudIdentityErrorsAreStable loads configurations with two
// mistakes of one kind many times, and expects the one first in name order
// every time: Go walks maps in a random order.
func TestLoad_CloudIdentityErrorsAreStable(t *testing.T) {
	tests := []struct {
		name  string
		apps  string
		extra string
		want  string
	}{
		{
			name: "two identities with a bad client ID",
			apps: `
  release:
    app_id: 1
    signer:
      cloud_identity: b-vault
      key_id: "` + testKeyID + `"
  deploy:
    app_id: 2
    signer:
      cloud_identity: a-vault
      key_id: "` + testKeyID + `"
`,
			extra: `
cloud_identities:
  b-vault:
    azure:
      client_id: "id-b"
      tenant_id: "` + testTenantID + `"
  a-vault:
    azure:
      client_id: "id-a"
      tenant_id: "` + testTenantID + `"
`,
			want: "cloud_identities.a-vault.azure.client_id",
		},
		{
			name: "two apps naming an undefined identity",
			apps: `
  beta:
    app_id: 1
    signer:
      cloud_identity: missing-b
      key_id: "` + testKeyID + `"
  alpha:
    app_id: 2
    signer:
      cloud_identity: missing-a
      key_id: "` + testKeyID + `"
`,
			extra: oneIdentity,
			want:  `app "alpha": signer.cloud_identity "missing-a"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeTestConfig(t, signerYAML(tt.apps, tt.extra))
			for i := range 20 {
				_, err := Load(path)
				if err == nil || !strings.Contains(err.Error(), tt.want) {
					t.Fatalf("load %d: error %v, want one containing %q", i, err, tt.want)
				}
			}
		})
	}
}

// TestLoad_InstanceAndIdentityNamesShareOneRule runs the same names through
// a pool instance and a cloud identity: both accept and refuse exactly the
// same ones, up to and past maxNameLen, so neither rule can drift alone.
func TestLoad_InstanceAndIdentityNamesShareOneRule(t *testing.T) {
	keyPath := writeTestKey(t)
	tests := []struct {
		name    string
		value   string
		wantErr string
	}{
		{name: "the longest name", value: strings.Repeat("v", maxNameLen)},
		{name: "one character too long", value: strings.Repeat("v", maxNameLen+1), wantErr: "name exceeds maximum length of 100"},
		{name: "every allowed character", value: "Vault.v1/a_b-9"},
		{name: "a space", value: "vault one", wantErr: "name contains invalid characters"},
		{name: "a colon", value: "vault:one", wantErr: "name contains invalid characters"},
	}
	forms := []struct {
		name string
		yaml func(value string) string
	}{
		{name: "instance", yaml: func(value string) string {
			return signerYAML(`
  checkout:
    instances:
      - name: "` + value + `"
        app_id: 1
        private_key_path: "` + keyPath + `"
`)
		}},
		{name: "identity", yaml: func(value string) string {
			return signerYAML(`
  default:
    app_id: 1
    signer:
      cloud_identity: "`+value+`"
      key_id: "`+testKeyID+`"
`, `
cloud_identities:
  "`+value+`":
    azure:
      client_id: "`+testClientA+`"
      tenant_id: "`+testTenantID+`"
`)
		}},
	}
	for _, tt := range tests {
		for _, form := range forms {
			t.Run(tt.name+"/"+form.name, func(t *testing.T) {
				_, err := Load(writeTestConfig(t, form.yaml(tt.value)))
				switch {
				case tt.wantErr == "" && err != nil:
					t.Fatalf("Load() error: %v, want the name accepted", err)
				case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
					t.Fatalf("Load() error: %v, want one containing %q", err, tt.wantErr)
				}
			})
		}
	}
}

// TestLoad_SignerFromEnvironment checks that a signer can be set from the
// environment, naming an identity the YAML defines: cloud_identities itself
// has no environment form (ADR github-sts/0020).
func TestLoad_SignerFromEnvironment(t *testing.T) {
	t.Run("flat", func(t *testing.T) {
		t.Setenv("GITHUBSTS_APP_DEFAULT_SIGNER_CLOUD_IDENTITY", "vault-one")
		t.Setenv("GITHUBSTS_APP_DEFAULT_SIGNER_KEY_ID", testKeyID)
		cfg, err := Load(writeTestConfig(t, signerYAML(`
  default:
    app_id: 123456
`, oneIdentity)))
		if err != nil {
			t.Fatalf("Load() error: %v", err)
		}
		if got := cfg.Apps["default"].Instances[0].Signer; got.CloudIdentity != "vault-one" || got.KeyID != testKeyID {
			t.Errorf("Signer = %+v, want the environment's", got)
		}
	})

	t.Run("instance", func(t *testing.T) {
		t.Setenv("GITHUBSTS_APP_CHECKOUT_INSTANCE_1_APP_ID", "111111")
		t.Setenv("GITHUBSTS_APP_CHECKOUT_INSTANCE_1_SIGNER_CLOUD_IDENTITY", "vault-one")
		t.Setenv("GITHUBSTS_APP_CHECKOUT_INSTANCE_1_SIGNER_KEY_ID", testKeyID)
		cfg, err := Load(writeTestConfig(t, signerYAML(`
  checkout:
    org_policy_repo: ".github"
`, oneIdentity)))
		if err != nil {
			t.Fatalf("Load() error: %v", err)
		}
		insts := cfg.Apps["checkout"].Instances
		if len(insts) != 1 || insts[0].Signer.KeyID != testKeyID || insts[0].Signer.CloudIdentity != "vault-one" || insts[0].AppID != 111111 {
			t.Errorf("Instances = %+v, want one instance with the environment's signer", insts)
		}
	})
}
