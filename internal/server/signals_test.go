package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/depthmark/github-sts/internal/tracing"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

// hugeMethod is the request that took /metrics from 11 KB to 2.6 MB before
// the method label had a fixed set of values.
var hugeMethod = strings.Repeat("M", 200<<10)

// sendInventedRequests sends what a caller with no token chooses: 50
// distinct invented methods, then the 200 KB method with a 1 KB path, user
// agent, Host and X-Forwarded-For.
func sendInventedRequests(t *testing.T, h http.Handler) {
	t.Helper()
	long := strings.Repeat("x", 1<<10)
	for i := range 50 {
		path := "/sts/exchange"
		if i%2 == 1 {
			path = "/nowhere"
		}
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Method = fmt.Sprintf("INVENTED%02d", i)
		h.ServeHTTP(httptest.NewRecorder(), req)
	}

	req := httptest.NewRequest(http.MethodGet, "/"+long, nil)
	req.Method = hugeMethod
	req.Host = long
	req.Header.Set("User-Agent", long)
	req.Header.Set("X-Forwarded-For", long)
	h.ServeHTTP(httptest.NewRecorder(), req)
}

func TestNew_InventedMethodsAddOnlyKnownMethodLabels(t *testing.T) {
	h, registry := newChainTestHandler(t, slog.New(slog.DiscardHandler))
	sendInventedRequests(t, h)

	families, err := registry.Gather()
	if err != nil {
		t.Fatalf("Gather() error: %v", err)
	}
	for _, name := range []string{"githubsts_http_requests_total", "githubsts_http_request_duration_seconds"} {
		t.Run(name, func(t *testing.T) {
			methods := map[string]bool{}
			for _, family := range families {
				if family.GetName() != name {
					continue
				}
				for _, metric := range family.GetMetric() {
					for _, label := range metric.GetLabel() {
						if label.GetName() == "method" {
							methods[label.GetValue()] = true
						}
					}
				}
			}
			if !methods[otherMethod] {
				t.Fatalf("%d method labels, none %q, want it among them", len(methods), otherMethod)
			}
			for method := range methods {
				if _, known := knownMethods[method]; !known && method != otherMethod {
					t.Errorf("method label %.40q is outside the nine known methods and %q", method, otherMethod)
				}
			}
		})
	}
}

// TestNew_UnauthenticatedExchangesAddNoSeries repeats the attack that got a
// 256 MiB container killed after about 2,000 requests: exchanges with no valid
// token, each with a new issuer, scope, identity and App. It reads every
// metric, not only the ones that once took these values, because a series is
// never removed: one label a caller can choose grows the process until it dies.
func TestNew_UnauthenticatedExchangesAddNoSeries(t *testing.T) {
	const invented = "inventedbycaller"
	h, registry := newChainTestHandler(t, slog.New(slog.DiscardHandler))

	encode := base64.RawURLEncoding.EncodeToString
	unsigned := func(iss string) string {
		return encode([]byte(`{"alg":"RS256","kid":"x"}`)) + "." + encode([]byte(`{"iss":"`+iss+`"}`)) + ".AAAA"
	}
	attack := func(i int) {
		value := fmt.Sprintf("%s%d", invented, i)
		for _, authorization := range []string{
			"",
			"Bearer " + value,
			"Bearer " + unsigned(value),
			"Bearer " + unsigned(value+strings.Repeat("A", 40<<10)),
		} {
			target := fmt.Sprintf("/sts/exchange?scope=%[1]s/%[1]s&identity=%[1]s&app=%[1]s", value)
			req := httptest.NewRequest(http.MethodGet, target, nil)
			req.Header.Set("Authorization", authorization)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403, so the request reached token validation; body=%s", w.Code, w.Body)
			}
		}
	}
	series := func() map[string]int {
		families, err := registry.Gather()
		if err != nil {
			t.Fatalf("Gather() error: %v", err)
		}
		counts := map[string]int{}
		for _, family := range families {
			counts[family.GetName()] = len(family.GetMetric())
			for _, metric := range family.GetMetric() {
				for _, label := range metric.GetLabel() {
					if strings.Contains(label.GetValue(), invented) {
						t.Fatalf("%s: label %s = %.40q, invented by a caller with no valid token", family.GetName(), label.GetName(), label.GetValue())
					}
				}
			}
		}
		return counts
	}

	attack(0)
	before := series()
	for _, name := range []string{"githubsts_token_exchanges_total", "githubsts_oidc_validation_errors_total"} {
		if before[name] == 0 {
			t.Fatalf("%s has no series, want the refused exchanges counted", name)
		}
	}
	for i := range 50 {
		attack(i + 1)
	}
	if after := series(); !maps.Equal(after, before) {
		t.Errorf("series per metric grew under attack:\n got %v\nwant %v", after, before)
	}
}

func TestNew_RequestValuesAreBoundedInSpansAndLogs(t *testing.T) {
	previous := otel.GetTracerProvider()
	var logs bytes.Buffer
	h, _ := newChainTestHandler(t, slog.New(slog.NewJSONHandler(&logs, nil)))
	logs.Reset() // keep only the access lines of the requests below

	// After New: with tracing off, New installs a noop provider, and otelhttp
	// asks for the global provider on every request.
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(
		sdktrace.WithSpanProcessor(tracing.BoundRequestValues()),
		sdktrace.WithSpanProcessor(recorder),
	)
	otel.SetTracerProvider(provider)
	t.Cleanup(func() {
		_ = provider.Shutdown(context.Background())
		otel.SetTracerProvider(previous)
	})

	sendInventedRequests(t, h)

	t.Run("spans", func(t *testing.T) {
		spans := recorder.Ended()
		if len(spans) != 51 {
			t.Fatalf("ended spans = %d, want 51", len(spans))
		}
		for _, span := range spans {
			if len(span.Name()) > 256 {
				t.Errorf("span name is %d bytes, want at most 256", len(span.Name()))
			}
			for _, kv := range span.Attributes() {
				if kv.Value.Type() == attribute.STRING && len(kv.Value.AsString()) > 256 {
					t.Errorf("span %.40q attribute %s is %d bytes, want at most 256", span.Name(), kv.Key, len(kv.Value.AsString()))
				}
			}
		}
		if got := spans[len(spans)-1].Name(); got != "HTTP other" {
			t.Errorf("span name for the 200 KB method = %.40q, want %q", got, "HTTP other")
		}
	})

	t.Run("access log", func(t *testing.T) {
		var lines []map[string]any
		scanner := bufio.NewScanner(&logs)
		scanner.Buffer(nil, 1<<20)
		for scanner.Scan() {
			var line map[string]any
			if err := json.Unmarshal(scanner.Bytes(), &line); err != nil {
				t.Fatalf("decode log line: %v", err)
			}
			if line["msg"] == "access" {
				lines = append(lines, line)
			}
		}
		if len(lines) != 51 {
			t.Fatalf("access lines = %d, want 51", len(lines))
		}
		for _, line := range lines {
			for key, value := range line {
				if s, ok := value.(string); ok && len(s) > 256 {
					t.Errorf("access log field %s is %d bytes, want at most 256", key, len(s))
				}
			}
		}
		last := lines[len(lines)-1]
		for _, key := range []string{"method", "path"} {
			if s, _ := last[key].(string); !strings.HasSuffix(s, truncatedMark) {
				t.Errorf("cut access log field %s = %.40q..., want it to end with %q", key, s, truncatedMark)
			}
		}
		if got := lines[0]["method"]; got != "INVENTED00" {
			t.Errorf("short method logged as %q, want INVENTED00 unchanged", got)
		}
	})
}

func TestMethodLabel(t *testing.T) {
	tests := []struct {
		name   string
		method string
		want   string
	}{
		{name: "known method", method: http.MethodGet, want: http.MethodGet},
		{name: "last known method", method: http.MethodTrace, want: http.MethodTrace},
		{name: "invented method", method: "INVENTED", want: otherMethod},
		{name: "known method in lower case", method: "get", want: otherMethod},
		{name: "200 KB method", method: hugeMethod, want: otherMethod},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := methodLabel(tt.method); got != tt.want {
				t.Errorf("methodLabel(%.40q) = %q, want %q", tt.method, got, tt.want)
			}
		})
	}
}

func TestSpanName(t *testing.T) {
	tests := []struct {
		name   string
		method string
		path   string
		want   string
	}{
		{name: "known method on a route", method: http.MethodPost, path: "/sts/exchange", want: "POST /sts/exchange"},
		{name: "invented method on a route", method: "INVENTED", path: "/sts/exchange", want: "HTTP /sts/exchange"},
		{name: "200 KB method on an unknown path", method: hugeMethod, path: "/nowhere", want: "HTTP other"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tt.path, nil)
			req.Method = tt.method
			if got := spanName(req); got != tt.want {
				t.Errorf("spanName() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestTruncateLogged(t *testing.T) {
	keep := 256 - len(truncatedMark)
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "short value", in: "/sts/exchange", want: "/sts/exchange"},
		{name: "exactly 256 bytes", in: strings.Repeat("a", 256), want: strings.Repeat("a", 256)},
		{name: "257 bytes", in: strings.Repeat("a", 257), want: strings.Repeat("a", keep) + truncatedMark},
		{
			// "é" is 2 bytes, so the byte at the cut is the second half of one.
			name: "cut inside a character",
			in:   strings.Repeat("a", keep-1) + strings.Repeat("é", 10),
			want: strings.Repeat("a", keep-1) + truncatedMark,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := truncateLogged(tt.in)
			if got != tt.want {
				t.Errorf("truncateLogged() = %.40q... (%d bytes), want %.40q... (%d bytes)", got, len(got), tt.want, len(tt.want))
			}
			if len(got) > 256 {
				t.Errorf("truncateLogged() is %d bytes, want at most 256", len(got))
			}
		})
	}
}
