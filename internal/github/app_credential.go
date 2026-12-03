package github

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	ststracing "github.com/depthmark/github-sts/internal/tracing"
	"github.com/depthmark/go-ghkit"
	"go.opentelemetry.io/otel/trace"
)

// appJWTLifetime is how far in the future the App JWT expires. GitHub rejects
// an exp more than 10 minutes out. go-ghkit renews a cached JWT a minute
// before it expires, so an instance asks its key for one signature every 9
// minutes, whoever needs the JWT; with a key in a vault, that bounds the
// vault's load too.
const appJWTLifetime = 10 * time.Minute

// ErrAppCredential marks a failure to obtain the credential that
// authenticates as the GitHub App itself. Nothing was sent to GitHub: the key
// could not sign, or its vault could not be reached.
var ErrAppCredential = errors.New("github app credential unavailable")

// AppCredentialSource is the credential that authenticates as one physical
// GitHub App, and the only code in this package that knows how it is
// produced: a go-ghkit App whose JWT a ghkit.Signer signs, in this process or
// in a vault. It never hands the JWT out: a request goes to GitHub as the App
// through Client, whose transport attaches the JWT for the API host alone
// (ADR githubauth/0003). GitHub's planned federated credentials for Apps
// (github/roadmap#1288) would replace the signer here and nowhere else (ADR
// github-sts/0018, point 1).
//
// One source is shared by an instance's AppTokenProvider and by both
// background pollers, so a vault-held key is asked for one signature per
// cache period, whichever of them needs the JWT first.
type AppCredentialSource struct {
	appName  string
	instance string
	appID    int64
	app      *ghkit.App
}

// NewAppCredentialSource returns the credential source for one physical
// GitHub App, whose JWT signer signs and whose requests go to apiURL's host
// alone. appName and instance label its spans and errors, as on
// AppTokenProvider.
func NewAppCredentialSource(appName, instance string, appID int64, signer ghkit.Signer, apiURL string) (*AppCredentialSource, error) {
	s := &AppCredentialSource{appName: appName, instance: instance, appID: appID}
	app, err := ghkit.New(ghkit.AppID(appID), signer,
		ghkit.WithBaseURL(apiURL),
		ghkit.WithJWTLifetime(appJWTLifetime),
		ghkit.WithTrace(s.trace()),
	)
	if err != nil {
		return nil, fmt.Errorf("app %q instance %q: %w", appName, instance, err)
	}
	s.app = app
	return s, nil
}

// AppID returns the GitHub App ID this source authenticates as.
func (s *AppCredentialSource) AppID() int64 {
	return s.appID
}

// Prime signs and caches a first App JWT. The server calls it at startup so
// that a key which cannot sign (a wrong key identifier, a missing role, an
// unreachable vault) stops the broker before it takes traffic, rather than
// failing every exchange later.
func (s *AppCredentialSource) Prime(ctx context.Context) error {
	return s.credentialError(s.app.Prime(ctx))
}

// Client returns a copy of base whose requests go to GitHub as the App: its
// transport wraps base's and attaches the App JWT to requests for the API
// host, refusing any other before it is sent. A request it cannot sign for
// fails with an error wrapping ErrAppCredential, and nothing is sent. Use it
// for App-level calls only: a request that carries an installation token goes
// through base, since the transport refuses one that has a credential.
func (s *AppCredentialSource) Client(base *http.Client) *http.Client {
	c := *base
	c.Transport = credentialTransport{source: s, next: s.app.Transport(base.Transport)}
	return &c
}

// credentialTransport marks a failed signature with ErrAppCredential, the
// error this package's callers branch on.
type credentialTransport struct {
	source *AppCredentialSource
	next   http.RoundTripper
}

func (t credentialTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.next.RoundTrip(req)
	return resp, t.source.credentialError(err)
}

// credentialError wraps a failure to sign the App JWT with ErrAppCredential
// and the instance's name, and returns any other error as it is.
func (s *AppCredentialSource) credentialError(err error) error {
	if err == nil || !errors.Is(err, ghkit.ErrSign) {
		return err
	}
	return fmt.Errorf("%w: app %q instance %q: %w", ErrAppCredential, s.appName, s.instance, err)
}

// appCredentialFailure returns the credential failure in err, a request the
// App's transport could not sign for, without the *url.Error the client
// wraps it in; or nil when err is another failure.
func appCredentialFailure(err error) error {
	if !errors.Is(err, ErrAppCredential) {
		return nil
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}

// trace opens, from go-ghkit's hooks, the spans an App JWT request has here:
// github.app_jwt.get with its cache result, and github.app_jwt.sign under it
// only when the request starts a signature. go-ghkit runs the signature on
// the context JWTStart returned, so the sign span nests under the get span of
// the request that started it.
func (s *AppCredentialSource) trace() *ghkit.Trace {
	return &ghkit.Trace{
		JWTStart: func(ctx context.Context) context.Context {
			ctx, _ = ststracing.Tracer().Start(ctx, "github.app_jwt.get",
				trace.WithAttributes(ststracing.CacheAttributes(s.appName, s.instance, "app_jwt", "")...),
			)
			return ctx
		},
		JWTDone: func(ctx context.Context, result ghkit.CacheResult, err error) {
			span := trace.SpanFromContext(ctx)
			span.SetAttributes(ststracing.AttrCacheResult.String(string(result)))
			endGitHubSpan(span, s.credentialError(err))
		},
		SignStart: func(ctx context.Context) context.Context {
			ctx, _ = ststracing.Tracer().Start(ctx, "github.app_jwt.sign",
				trace.WithAttributes(ststracing.GitHubOperationAttributes(s.appName, s.instance, "sign_app_jwt", "")...),
			)
			return ctx
		},
		SignDone: func(ctx context.Context, err error) {
			span := trace.SpanFromContext(ctx)
			if err != nil {
				ststracing.MarkError(span, "github_app_jwt_sign_failed")
			} else {
				span.SetAttributes(ststracing.StageResult("success"))
			}
			span.End()
		},
	}
}
