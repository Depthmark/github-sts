package config

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/depthmark/go-ghkit"
)

// rsaPEM encodes a new RSA key of bits as one PEM block of blockType, in
// PKCS #8 when pkcs8 is set and PKCS #1 otherwise, with headers.
func rsaPEM(t *testing.T, bits int, pkcs8 bool, blockType string, headers map[string]string) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("generating a %d-bit key: %v", bits, err)
	}
	der := x509.MarshalPKCS1PrivateKey(key)
	if pkcs8 {
		if der, err = x509.MarshalPKCS8PrivateKey(key); err != nil {
			t.Fatalf("encoding PKCS #8: %v", err)
		}
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: blockType, Headers: headers, Bytes: der}))
}

// TestParsePrivateKeys_RefusesWhatGitHubDoesNotGenerate checks that each PEM
// go-ghkit refuses stops Load naming the app, the instance and the field, and
// that the error holds no key material.
func TestParsePrivateKeys_RefusesWhatGitHubDoesNotGenerate(t *testing.T) {
	githubKey := rsaPEM(t, 2048, false, "RSA PRIVATE KEY", nil)
	small := rsaPEM(t, 1024, false, "RSA PRIVATE KEY", nil)
	tests := []struct {
		name     string
		pem      string
		fromFile bool
	}{
		{name: "not a PEM", pem: "not-a-pem"},
		{name: "data after the block", pem: githubKey + githubKey},
		{name: "PEM headers", pem: rsaPEM(t, 2048, false, "RSA PRIVATE KEY", map[string]string{"Proc-Type": "4,ENCRYPTED"})},
		{name: "another block type", pem: rsaPEM(t, 2048, false, "PUBLIC KEY", nil)},
		{name: "under 2048 bits", pem: small},
		{name: "under 2048 bits, from a file", pem: small, fromFile: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inst := AppInstanceConfig{Name: "i1", AppID: 1, PrivateKey: tt.pem}
			field := "private_key"
			if tt.fromFile {
				path := filepath.Join(t.TempDir(), "key.pem")
				if err := os.WriteFile(path, []byte(tt.pem), 0o600); err != nil {
					t.Fatalf("writing the key: %v", err)
				}
				inst.PrivateKey, inst.PrivateKeyPath, field = "", path, "private_key_path"
			}
			cfg := defaults()
			cfg.Apps["test"] = AppConfig{Instances: []AppInstanceConfig{inst}}

			err := cfg.parsePrivateKeys()
			if !errors.Is(err, ghkit.ErrInvalidKey) {
				t.Fatalf("error = %v, want ghkit.ErrInvalidKey", err)
			}
			for _, want := range []string{`app "test"`, `instance "i1"`, field + ":"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not name %s", err, want)
				}
			}
			probes := []string{"-----BEGIN"}
			if lines := strings.Split(tt.pem, "\n"); len(lines) > 1 && len(lines[1]) > 16 {
				probes = append(probes, lines[1][:16]) // key material from the PEM body
			}
			for _, probe := range probes {
				if strings.Contains(err.Error(), probe) {
					t.Fatalf("error holds %q: %s", probe, err)
				}
			}
		})
	}
}

func TestParsePrivateKeys_LoadsWhatGitHubGenerates(t *testing.T) {
	keys := map[string]string{
		"PKCS #1, as GitHub writes it": rsaPEM(t, 2048, false, "RSA PRIVATE KEY", nil),
		"PKCS #8":                      rsaPEM(t, 2048, true, "PRIVATE KEY", nil),
	}
	for name, key := range keys {
		t.Run(name, func(t *testing.T) {
			cfg := defaults()
			cfg.Apps["test"] = AppConfig{Instances: []AppInstanceConfig{{Name: "i1", AppID: 1, PrivateKey: key}}}
			if err := cfg.parsePrivateKeys(); err != nil {
				t.Fatalf("parsePrivateKeys: %v", err)
			}
			if cfg.Apps["test"].Instances[0].PEMSigner == nil {
				t.Fatal("the instance has no PEM signer")
			}
		})
	}
}
