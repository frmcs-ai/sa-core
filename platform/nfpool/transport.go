// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package nfpool

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// pinKey carries a per-request instance pin through the context.
type pinKey struct{}

// WithInstance pins every request made with the returned context to
// the NF instance with the given nfInstanceId. Balance resolves the
// pin against the pool's candidate set and FAILS the request when the
// instance is absent — deliberately no fallback to round-robin: a
// UE-associated operation (TS 29.518 N1N2 toward the serving AMF)
// sent to the wrong instance does not error, it silently does the
// wrong thing (the 1M rung's 258-of-500,000 paging answers).
func WithInstance(ctx context.Context, nfInstanceID string) context.Context {
	return context.WithValue(ctx, pinKey{}, nfInstanceID)
}

func pinnedInstance(ctx context.Context) (string, bool) {
	id, ok := ctx.Value(pinKey{}).(string)
	return id, ok && id != ""
}

// SelectForContext applies the same instance pin as Balance. A nil instance
// means discovery has no candidate; callers without a configured static
// endpoint must reject the operation rather than invent an authority.
func (p *Pool) SelectForContext(ctx context.Context) (*Instance, error) {
	if id, ok := pinnedInstance(ctx); ok {
		in := p.SelectByID(id)
		if in == nil {
			return nil, fmt.Errorf("nfpool: pinned %s instance %s is not in the candidate set", p.Target(), id)
		}
		return in, nil
	}
	return p.Select(), nil
}

// ResolveBaseURL selects and pins the NRF-discovered producer for one SBI
// operation. When a pool is configured, staticEndpoint is deliberately
// ignored: TS 23.501 Annex E Model B has no implicit Model-A fallback when
// discovery has no candidate. The returned context carries the selected
// nfInstanceId so Balance routes the request to that exact instance.
func ResolveBaseURL(ctx context.Context, p *Pool, staticEndpoint string) (context.Context, string, error) {
	if p == nil {
		base := strings.TrimRight(staticEndpoint, "/")
		if err := validateBaseURL(base); err != nil {
			return ctx, "", err
		}
		return ctx, base, nil
	}
	in, err := p.SelectForContext(ctx)
	if err != nil {
		return ctx, "", err
	}
	if in == nil {
		return ctx, "", fmt.Errorf("nfpool: no discovered %s instance available", p.Target())
	}
	if in.ID == "" {
		return ctx, "", fmt.Errorf("nfpool: discovered %s instance has no nfInstanceId", p.Target())
	}
	base := in.Scheme + "://" + in.Host
	if err := validateBaseURL(base); err != nil {
		return ctx, "", fmt.Errorf("nfpool: discovered %s instance %s: %w", p.Target(), in.ID, err)
	}
	return WithInstance(ctx, in.ID), strings.TrimRight(base, "/"), nil
}

func validateBaseURL(base string) error {
	if base == "" {
		return fmt.Errorf("nfpool: endpoint is empty")
	}
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("nfpool: endpoint %q is not an HTTP(S) authority", base)
	}
	return nil
}

// Balance wraps next so every request is routed to a Pool-selected NF
// instance instead of to whatever host the caller built its URL with.
//
// # WHY A ROUNDTRIPPER AND NOT A CLIENT API
//
// Ten SBI clients already exist, each holding a base URL and composing
// paths onto it (nsmf, nudm, nausf, nchf, namf, npcf, nudr). Changing
// how each one addresses its producer would be ten edits of the same
// shape — which is precisely the copy-paste class that produced the
// defect being fixed. Rewriting the authority one layer down leaves
// every client's URL-building untouched and gets them all at once.
//
// The interaction with h2c is the point. *http2.Transport pools
// connections per AUTHORITY, so rewriting req.URL.Host per request
// means the consumer holds one multiplexed connection to EACH producer
// instance and spreads requests across them. Before this, the authority
// was a single ClusterIP for every request, which is why one connection
// was all that ever existed.
//
// # WHY AN EMPTY POOL FAILS CLOSED
//
// A configured pool means the deployment selected NRF-based direct
// communication. Sending to the URL used to construct the request when no
// candidate exists would silently switch communication model and may reach a
// producer the NRF did not select. The operation therefore fails explicitly.
func Balance(p *Pool, next http.RoundTripper) http.RoundTripper {
	if p == nil {
		return next
	}
	if next == nil {
		next = http.DefaultTransport
	}
	return roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		in, err := p.SelectForContext(req.Context())
		if err != nil {
			return nil, err
		}
		if in == nil {
			return nil, fmt.Errorf("nfpool: no discovered %s instance available", p.Target())
		}
		// RoundTrip must not modify the request it is given
		// (net/http.RoundTripper contract), so clone before rewriting.
		// Shallow-copying the URL matters too: the caller may reuse it.
		r2 := req.Clone(req.Context())
		u := *req.URL
		u.Scheme = in.Scheme
		u.Host = in.Host
		r2.URL = &u
		// Host header follows the authority unless the caller pinned
		// one deliberately. Leaving a stale Host would make the
		// producer see a request addressed to the ClusterIP, which
		// breaks virtual-host routing and any authority-based check.
		if req.Host == "" || req.Host == req.URL.Host {
			r2.Host = in.Host
		}
		return next.RoundTrip(r2)
	})
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
