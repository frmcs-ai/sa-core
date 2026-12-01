// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package nrfreg

import (
	"context"
	"net/url"
	"strings"

	"github.com/makemytechnology/mmt-studio-core/platform/nfpool"
)

// PoolDiscoverer adapts DiscoverAll into a nfpool.DiscoverFunc, so a
// consumer gets the WHOLE candidate set instead of one profile.
//
// # THE ONE-LINE VERSION OF THE DEFECT
//
// Consumers called DiscoverFirst. The name is honest about what it
// does; the architecture was not. TS 23.501 Annex E Model B expects the
// consumer to select an NF INSTANCE per request, and DiscoverFirst
// returns exactly one and pins to it — after which the only thing
// spreading load was kube-proxy balancing HTTP/1.1 connections behind a
// ClusterIP. h2c multiplexed those connections down to one and the
// pinning became visible: 8 SMF replicas reached by 3, a 3-replica UDR
// fleet running 99.7% on one pod.
//
// Pair this with nfpool.Balance and the consumer's existing SBI client
// needs no other change.
func (c *Client) PoolDiscoverer(targetNFType, requesterNFType string) nfpool.DiscoverFunc {
	return func(ctx context.Context) ([]nfpool.Instance, error) {
		profs, err := c.DiscoverAll(ctx, targetNFType, requesterNFType)
		if err != nil {
			return nil, err
		}
		out := make([]nfpool.Instance, 0, len(profs))
		for i := range profs {
			p := &profs[i]
			raw := p.URL()
			if raw == "" {
				continue
			}
			u, uErr := url.Parse(raw)
			if uErr != nil || u.Host == "" {
				continue
			}
			in := nfpool.Instance{
				ID:     p.NfInstanceId.String(),
				Scheme: u.Scheme,
				Host:   u.Host,
				Status: strings.ToUpper(strings.TrimSpace(p.NfStatus)),
				// Absent priority must NOT become 0: TS 29.510
				// §6.1.6.2.2 makes LOWER more preferred, so defaulting
				// to zero would rank every profile that omits the field
				// above every profile that sets it.
				Priority: nfpool.DefaultPriority,
			}
			if p.Priority != nil {
				in.Priority = *p.Priority
			}
			if p.Capacity != nil {
				in.Capacity = *p.Capacity
			}
			if p.Load != nil {
				in.Load = *p.Load
			}
			out = append(out, in)
		}
		return out, nil
	}
}
