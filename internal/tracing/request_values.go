package tracing

import (
	"context"
	"unicode/utf8"

	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
)

// maxRequestValueBytes bounds each value otelhttp copies from a request onto
// its server span. A caller chooses those bytes, with or without a token, and
// the exporter and the Collector's spanmetrics connector would otherwise carry
// them whole: one 200 KB method became a 200 KB attribute. 256 bytes keeps any
// real method, path, user agent or address readable.
const maxRequestValueBytes = 256

// requestValueKeys are the attributes otelhttp fills from the raw request: a
// method it does not know, the path, the User-Agent header, the Host header
// and the first X-Forwarded-For entry.
//
// The exchange attributes are not here on purpose. They map the audit event,
// and a span must agree with its audit line (ADR 0013); a limit on the whole
// provider would cut sts.permissions.installation and sts.oidc.subject where
// the audit log keeps them whole.
var requestValueKeys = map[attribute.Key]struct{}{
	semconv.HTTPRequestMethodOriginalKey: {},
	semconv.URLPathKey:                   {},
	semconv.UserAgentOriginalKey:         {},
	semconv.ServerAddressKey:             {},
	semconv.ClientAddressKey:             {},
}

// BoundRequestValues returns the span processor that cuts every
// requestValueKeys attribute to maxRequestValueBytes as a span starts. Init
// registers it on the provider it builds; a test that builds its own provider
// registers it too.
//
// Start is the right moment because otelhttp sets all of these in its Start
// call, before the request reaches a handler. A value set later, such as the
// exchange span's user agent, is the audit event's own and is left alone.
func BoundRequestValues() sdktrace.SpanProcessor {
	return requestValueBound{}
}

type requestValueBound struct{}

func (requestValueBound) OnStart(_ context.Context, s sdktrace.ReadWriteSpan) {
	for _, kv := range s.Attributes() {
		if _, ok := requestValueKeys[kv.Key]; !ok || kv.Value.Type() != attribute.STRING {
			continue
		}
		// Setting the key again replaces the value: the SDK keeps the last
		// value of each key.
		if v := kv.Value.AsString(); len(v) > maxRequestValueBytes {
			s.SetAttributes(kv.Key.String(cutToBytes(v, maxRequestValueBytes)))
		}
	}
}

func (requestValueBound) OnEnd(sdktrace.ReadOnlySpan)      {}
func (requestValueBound) Shutdown(context.Context) error   { return nil }
func (requestValueBound) ForceFlush(context.Context) error { return nil }

// cutToBytes returns the longest prefix of s, which must be longer than
// limit, that fits in limit bytes and ends on a rune boundary, so the
// exporter never receives half a character.
func cutToBytes(s string, limit int) string {
	n := limit
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
