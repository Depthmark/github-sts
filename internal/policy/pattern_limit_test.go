package policy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp/syntax"
	"runtime"
	"strings"
	"testing"
)

const patternPolicyHead = `issuer: https://iss.example.com
audience: https://sts.example.com
permissions:
  contents: read
`

// allocatedBytes returns what f allocates, garbage included: an upper bound on
// the heap it needs that does not depend on when the collector runs.
func allocatedBytes(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// longClaimName fills the policy with few claims: yaml.v3 compares every pair of
// keys, so 1 MB of short names takes seconds to decode.
func longClaimName(i int) string { return fmt.Sprintf("c%0250d", i) }

func claimPatterns(count int, pattern string) string {
	var b strings.Builder
	b.WriteString("claim_pattern:\n")
	for i := range count {
		fmt.Fprintf(&b, "  %s: '%s'\n", longClaimName(i), pattern)
	}
	return b.String()
}

func TestParsePolicy_RefusesPatternsOverTheLimit(t *testing.T) {
	const maxAllocated = 100 << 20
	tests := []struct {
		name      string
		selectors string
		field     string
	}{
		{
			name:      "large group repeated 1000 times",
			selectors: "subject_pattern: '(?:" + strings.Repeat("a", 3000) + "){1000}'\n",
			field:     "subject_pattern",
		},
		{
			name:      "large group repeated at least 1000 times",
			selectors: "subject_pattern: '(?:" + strings.Repeat("a", 3000) + "){1000,}'\n",
			field:     "subject_pattern",
		},
		{
			name:      "1 MB of small counted patterns",
			selectors: claimPatterns(3800, "(?:aaa){1000}"),
			field:     "claim_pattern for \"" + longClaimName(3) + "\"",
		},
		{
			// Each \pL is one step, but 5 KB once parsed.
			name:      "1 MB of Unicode classes",
			selectors: "subject_pattern: '" + strings.Repeat(`\pL`, 340_000) + "'\n",
			field:     "subject_pattern",
		},
		{
			name:      "subject_pattern and claim_pattern together",
			selectors: "subject_pattern: '(?:aaaaa){1000}'\nclaim_pattern:\n  ref: '(?:aaaaa){1000}'\n",
			field:     `claim_pattern for "ref"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := []byte(patternPolicyHead + tt.selectors)
			var err error
			allocated := allocatedBytes(func() { _, err = ParsePolicy(data) })

			var validationErr *ValidationError
			if !errors.As(err, &validationErr) {
				t.Fatalf("error = %.400v (%T), want *ValidationError", err, err)
			}
			for _, want := range []string{tt.field, "limit of 10000 steps"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error = %.400q, want it to contain %q", err, want)
				}
			}
			if allocated > maxAllocated {
				t.Errorf("allocated %d bytes, want at most %d", allocated, maxAllocated)
			}
		})
	}
}

func TestParsePolicy_AcceptsPatternsUpToTheLimit(t *testing.T) {
	// The two anchors take 2 of the 10,000 steps.
	atLimit := patternPolicyHead + "subject_pattern: '(?:" + strings.Repeat("a", 4999) + "){2}'\n"
	if _, err := ParsePolicy([]byte(atLimit)); err != nil {
		t.Fatalf("policy at the limit refused: %.200v", err)
	}
	overLimit := strings.Replace(atLimit, "){2}'", "){2}a'", 1)
	if _, err := ParsePolicy([]byte(overLimit)); err == nil {
		t.Fatal("policy one step over the limit accepted")
	}
}

// The count must never be below the program Go really builds, or the limit
// would not bound it.
func TestPatternSteps_CoversTheCompiledProgram(t *testing.T) {
	for _, pattern := range []string{
		"", "abc", ".*", "[a-f0-9-]+", "a?", "(a)(b)", "a|bc|[d-f]", `\pL`, "(?i)repo",
		"a{0}", "a{3}", "a{0,}", "a{1,}", "a{3,}", "a{0,3}", "a{2,5}", "(?:ab|c){2,5}", "(?:a{3}b){4,}", "(?:a*){0,}", "(?:a?){7}",
		"repo:myorg/myrepo:ref:refs/heads/(main|release/.*)",
	} {
		t.Run(pattern, func(t *testing.T) {
			re, err := syntax.Parse(fullMatch(pattern), syntax.Perl)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			got := patternSteps(re)
			prog, err := syntax.Compile(re.Simplify())
			if err != nil {
				t.Fatalf("Compile: %v", err)
			}
			// Every program has 2 instructions of its own: fail and match.
			if want := len(prog.Inst) - 2; got < want {
				t.Errorf("patternSteps = %d, want at least the %d compiled instructions", got, want)
			}
		})
	}
}

func TestParsePolicy_LoadsEveryExamplePolicy(t *testing.T) {
	paths, err := filepath.Glob("../../config/examples/*.sts.yaml")
	if err != nil || len(paths) == 0 {
		t.Fatalf("found %d example policies, error = %v", len(paths), err)
	}
	for _, path := range paths {
		t.Run(filepath.Base(path), func(t *testing.T) {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParsePolicy(data); err != nil {
				t.Fatalf("ParsePolicy: %v", err)
			}
		})
	}
}
