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
			name: "alias of a repository",
			policy: strings.Replace(head, "https://iss.example.com", githubActionsIssuer, 1) +
				"github:\n  sources:\n    - &repo {owner_id: \"1\", repository_id: \"2\"}\n  target: *repo\n",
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
			if !errors.As(err, &validationErr) || !errors.Is(err, ErrPolicyTooLarge) {
				t.Fatalf("error = %v (%T), want a *ValidationError wrapping ErrPolicyTooLarge", err, err)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %q, want it to contain %q", err, tt.want)
			}
		})
	}
}
