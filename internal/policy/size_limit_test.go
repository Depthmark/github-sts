package policy

import (
	"errors"
	"strings"
	"testing"
)

// The limits are written out here, so raising one in the code fails this test:
// the time to decode a mapping grows with the square of its keys. No case reads
// a clock, which would fail at random on a busy machine.
func TestParsePolicy_SizeLimits(t *testing.T) {
	head := patternPolicyHead + "subject: workload-1\n"
	sized := func(size int) string { return head + "#" + strings.Repeat("x", size-len(head)-1) }
	tests := []struct {
		name   string
		policy string
		want   string // in the error; empty when the policy is accepted
	}{
		{name: "32 KB", policy: sized(32 << 10)},
		{name: "one byte over", policy: sized(32<<10 + 1), want: "limit of 32768 bytes"},
		{name: "100 keys", policy: head + claimPatterns(100, "a")},
		{name: "one key over", policy: head + claimPatterns(101, "a"), want: "limit of 100 keys"},
		{
			// 32 KB like this held a CPU core for 1.7 seconds.
			name:   "aliases of a mapping over the limit",
			policy: head + "github:\n  target: &a {" + strings.Repeat("k: 1, ", 101) + "}\n  sources: [*a, *a]\n",
			want:   "limit of 100 keys",
		},
		{
			// An alias of a repository was once accepted. It is now refused with
			// every other alias, because one alias of a long value expands to
			// exhaust memory and the key check cannot see through it.
			name: "alias of a repository",
			policy: strings.Replace(head, "https://iss.example.com", githubActionsIssuer, 1) +
				"github:\n  sources:\n    - &repo {owner_id: \"1\", repository_id: \"2\"}\n  target: *repo\n",
			want: "aliases are not allowed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParsePolicy([]byte(tt.policy))
			if tt.want == "" {
				if err != nil {
					t.Fatalf("policy refused: %v", err)
				}
				return
			}
			var validationErr *ValidationError
			if !errors.As(err, &validationErr) || !errors.Is(err, ErrPolicyRefused) {
				t.Fatalf("error = %v (%T), want a *ValidationError wrapping ErrPolicyRefused", err, err)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %q, want it to contain %q", err, tt.want)
			}
		})
	}
}

// TestParsePolicy_RefusesUnsafeYAMLShapes covers the YAML features a trust
// policy never needs and that a small file abuses to exhaust memory, hold a
// CPU core, or read differently from what it says. Each is refused by the node
// walk before the strict decode, so the input stays its own size. The payloads
// are kept small on purpose: the node walk refuses them at any size, and the
// cost of the shapes they stand for is measured in TestParsePolicy_SizeLimits.
func TestParsePolicy_RefusesUnsafeYAMLShapes(t *testing.T) {
	head := patternPolicyHead + "subject: workload-1\n"
	tests := []struct {
		name   string
		policy string
		want   string
	}{
		{name: "alias", policy: head + "github:\n  sources: [&r {owner_id: \"1\", repository_id: \"2\"}, *r]\n  target: *r\n", want: "aliases are not allowed"},
		{name: "merge key", policy: head + "<<: {subject: other}\n", want: "not a merge key"},
		{name: "explicit tag on a value", policy: head + "claim_pattern: !!map {ref: refs/heads/main}\n", want: "explicit tags are not allowed"},
		{name: "binary tag", policy: head + "repositories: [!!binary QUFB]\n", want: "explicit tags are not allowed"},
		{name: "duplicate key", policy: head + "audience: https://other.example.com\n", want: "already defined"},
		{name: "tag directive", policy: "%TAG !e! tag:example.com,2000:\n---\n" + head, want: "%TAG directive"},
		{name: "invalid UTF-8", policy: head + "subject: \"\xff\xfe\"\n", want: "UTF-8"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParsePolicy([]byte(tt.policy))
			var validationErr *ValidationError
			if !errors.As(err, &validationErr) || !errors.Is(err, ErrPolicyRefused) {
				t.Fatalf("error = %v (%T), want a *ValidationError wrapping ErrPolicyRefused", err, err)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %q, want it to contain %q", err, tt.want)
			}
		})
	}
}
