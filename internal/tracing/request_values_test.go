package tracing

import (
	"context"
	"strings"
	"testing"
	"unicode/utf8"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"go.opentelemetry.io/otel/trace"
)

// TestNewProvider_BoundsRequestValues goes through newProvider, the provider
// Init installs, so it fails if Init stops registering BoundRequestValues.
func TestNewProvider_BoundsRequestValues(t *testing.T) {
	long := strings.Repeat("x", 1<<10)
	tests := []struct {
		name          string
		kv            attribute.KeyValue
		setAfterStart bool
		wantLen       int
	}{
		{name: "invented method", kv: semconv.HTTPRequestMethodOriginal(strings.Repeat("M", 200<<10)), wantLen: 256},
		{name: "path", kv: semconv.URLPath(long), wantLen: 256},
		{name: "user agent", kv: semconv.UserAgentOriginal(long), wantLen: 256},
		{name: "Host header", kv: semconv.ServerAddress(long), wantLen: 256},
		{name: "X-Forwarded-For entry", kv: semconv.ClientAddress(long), wantLen: 256},
		{name: "path of exactly 256 bytes", kv: semconv.URLPath(long[:256]), wantLen: 256},
		{name: "short path", kv: semconv.URLPath("/sts/exchange"), wantLen: len("/sts/exchange")},
		{
			// "é" is 2 bytes: after one "a", byte 256 is the second half of one.
			name:    "cut inside a character",
			kv:      semconv.URLPath("a" + strings.Repeat("é", 200)),
			wantLen: 255,
		},
		{
			// The exchange attributes map the audit event, which keeps them
			// whole (ADR 0013).
			name:    "exchange attribute",
			kv:      AttrOIDCSubject.String(long),
			wantLen: len(long),
		},
		{
			// The exchange span's user agent is the audit event's, set after
			// otelhttp started the span.
			name:          "request value set after start",
			kv:            semconv.UserAgentOriginal(long),
			setAfterStart: true,
			wantLen:       len(long),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exporter := tracetest.NewInMemoryExporter()
			provider := newProvider(exporter, resource.Empty(), sdktrace.AlwaysSample())
			t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })

			var opts []trace.SpanStartOption
			if !tt.setAfterStart {
				opts = append(opts, trace.WithAttributes(tt.kv))
			}
			_, span := provider.Tracer("test").Start(context.Background(), "test", opts...)
			if tt.setAfterStart {
				span.SetAttributes(tt.kv)
			}
			span.End()
			if err := provider.ForceFlush(context.Background()); err != nil {
				t.Fatalf("ForceFlush() error: %v", err)
			}

			spans := exporter.GetSpans()
			if len(spans) != 1 {
				t.Fatalf("exported spans = %d, want 1", len(spans))
			}
			var got string
			var found bool
			for _, kv := range spans[0].Attributes {
				if kv.Key == tt.kv.Key {
					got, found = kv.Value.AsString(), true
				}
			}
			if !found {
				t.Fatalf("attribute %s missing from the exported span", tt.kv.Key)
			}
			if len(got) != tt.wantLen {
				t.Errorf("%s is %d bytes, want %d", tt.kv.Key, len(got), tt.wantLen)
			}
			if !strings.HasPrefix(tt.kv.Value.AsString(), got) {
				t.Errorf("%s = %.40q, want a prefix of the value set", tt.kv.Key, got)
			}
			if !utf8.ValidString(got) {
				t.Errorf("%s = %.40q is not valid UTF-8", tt.kv.Key, got)
			}
		})
	}
}
