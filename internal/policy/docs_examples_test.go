package policy

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// docPolicy finds a YAML block that starts with a policy, and the "Before"
// label above it when the page shows what no longer works.
var docPolicy = regexp.MustCompile("(?ms)(^\\*\\*(?:Before|Avant) ?:\\*\\*\\n\\n)?^```ya?ml\\n((?:#[^\\n]*\\n)*issuer: .*?)^```$")

// numericSubject is the only GitHub subject the broker accepts by default.
var numericSubject = regexp.MustCompile(`^repo:[^/:@]+@[0-9]+/`)

// A reader copies these policies, so each must be accepted, and a subject
// without IDs is not enough: it is well-formed, but matches no token.
func TestParsePolicy_LoadsEveryDocumentedPolicy(t *testing.T) {
	// The issuer that docs/content/*/oidc-issuers/github-actions.md declares.
	const declaredIssuer = githubActionsIssuer + "/myorg-enterprise"

	paths := []string{"../../deploy/helm/github-sts/README.md"}
	err := filepath.WalkDir("../../docs/content", func(path string, _ fs.DirEntry, err error) error {
		if strings.HasSuffix(path, ".md") {
			paths = append(paths, path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	accepted, refused := 0, 0
	for _, path := range paths {
		page, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range docPolicy.FindAllSubmatchIndex(page, -1) {
			line := 1 + strings.Count(string(page[:match[4]]), "\n")
			p, err := ParsePolicy(page[match[4]:match[5]], declaredIssuer)
			if match[2] >= 0 { // under "Before"
				refused++
				if err == nil {
					t.Errorf("%s:%d: the policy to replace is accepted, want it refused", path, line)
				}
				continue
			}
			accepted++
			if err != nil {
				t.Errorf("%s:%d: %v", path, line, err)
				continue
			}
			if subject := p.Subject + p.SubjectPattern; strings.HasPrefix(subject, "repo:") && !numericSubject.MatchString(subject) {
				t.Errorf("%s:%d: subject %q has no owner ID, so it matches no token by default", path, line, subject)
			}
		}
	}
	if accepted == 0 || refused == 0 {
		t.Fatalf("found %d policies to accept and %d to refuse, want some of each", accepted, refused)
	}
	t.Logf("%d policies to accept, %d to refuse", accepted, refused)
}
