package server

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/depthmark/github-sts/internal/config"
)

// Both routes work for a caller with no token, so both take from the one
// budget of its address. The rate is too low to refill it during the test.
func TestNew_RateLimitCoversEveryCostlyRoute(t *testing.T) {
	const exchange, validate = "/sts/exchange", "/sts/v1/trust-policy/validate"
	tests := []struct {
		name          string
		first, second string
	}{
		{name: "validation twice", first: validate, second: validate},
		{name: "exchange then validation", first: exchange, second: validate},
		{name: "validation then exchange", first: validate, second: exchange},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, _ := newChainTestHandler(t, slog.New(slog.DiscardHandler), func(cfg *config.Settings) {
				cfg.RateLimit = config.RateLimitConfig{Enabled: true, Rate: 0.001, Burst: 1}
			})
			post := func(path string) int {
				w := httptest.NewRecorder()
				h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, strings.NewReader("{}")))
				return w.Code
			}
			if got := post(tt.first); got == http.StatusTooManyRequests {
				t.Fatalf("first request to %s = 429, want it let through", tt.first)
			}
			if got := post(tt.second); got != http.StatusTooManyRequests {
				t.Errorf("second request, to %s = %d, want 429", tt.second, got)
			}
		})
	}
}
