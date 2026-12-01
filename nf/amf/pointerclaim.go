// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package amf

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	clientv3 "go.etcd.io/etcd/client/v3"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// claimAMFPointer claims the first free AMF pointer (0..63, TS 23.003
// §2.10.1 — 6 bits) within (region, set) via an etcd lease — the
// Phase-3 "real AMF set" hinge. Every replica of the set shares
// region+set but owns a DISTINCT pointer, which partitions the GUTI
// space: parallel AMFs mint 5G-GUTIs that can never collide, and a
// gNB (or peer AMF) can attribute a GUTI to the minting replica.
//
// Because UE context is externalized to UDSF, any set member can
// serve any GUTI — the stateless-CNF design makes intra-set NAS
// reroute unnecessary; the pointer exists for identity partitioning,
// not for stickiness. This is why a set needs no routing intelligence
// in front of it: a plain LoadBalancer Service to any member is
// always correct, so no SCTP-aware middlebox is required.
//
// ACROSS sets it is different — a peer set's members cannot read this
// set's UE context, so a GUTI whose GUAMI names another set must go
// there. That is what NAS Reroute handles
// (nf/amf/internal/ngap/reroute.go, TS 38.413 §8.6.3), and it is why
// decideReroute compares SET ids and ignores the pointer. See
// docs/N2-SCALING-ARCHITECTURE.md.
//
// The claim key is held by a 30 s lease kept alive for the pod's
// lifetime. The returned release func revokes it immediately, which
// matters on a planned scale-down: without it the pointer stays taken
// for up to the full TTL after the pod is gone, so a replacement
// starting inside that window has to pick a different one and the set
// churns its GUTI space for no reason. On an UNPLANNED death the TTL
// is still the backstop, exactly as before.
func claimAMFPointer(endpoints []string, region byte, set uint16, holder string, log *slog.Logger) (byte, func(), error) {
	cli, err := clientv3.New(clientv3.Config{
		Endpoints:   endpoints,
		DialTimeout: config.OperatorDuration("AMF_POINTER_DIAL_TIMEOUT"),
	})
	if err != nil {
		return 0, nil, fmt.Errorf("pointerclaim: dial etcd: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), config.OperatorDuration("AMF_POINTER_CLAIM_TIMEOUT"))
	defer cancel()

	lease, err := cli.Grant(ctx, int64(config.OperatorInt("AMF_POINTER_LEASE_SECONDS")))
	if err != nil {
		cli.Close()
		return 0, nil, fmt.Errorf("pointerclaim: lease grant: %w", err)
	}
	kaCh, err := cli.KeepAlive(context.Background(), lease.ID)
	if err != nil {
		cli.Close()
		return 0, nil, fmt.Errorf("pointerclaim: keepalive: %w", err)
	}
	go func() {
		// Drain keepalive acks for the pod's lifetime. Channel close =
		// lease lost (etcd away longer than the TTL); the claim will
		// re-appear free and a REPLACEMENT pod can take it — this pod
		// keeps its in-memory pointer (identities already minted stay
		// valid; the risk window mirrors any lease-based claim).
		for range kaCh {
		}
		log.Warn("amf: pointer-claim lease lost (etcd outage > TTL) — claim may be re-issued to a peer")
	}()

	for p := 0; p < 64; p++ {
		key := fmt.Sprintf("/mmt/amf/set/%d-%d/pointer/%d", region, set, p)
		resp, terr := cli.Txn(ctx).
			If(clientv3.Compare(clientv3.CreateRevision(key), "=", 0)).
			Then(clientv3.OpPut(key, holder, clientv3.WithLease(lease.ID))).
			Commit()
		if terr != nil {
			cli.Close()
			return 0, nil, fmt.Errorf("pointerclaim: txn: %w", terr)
		}
		if resp.Succeeded {
			log.Info("amf: AMF-set pointer claimed",
				"region", region, "set", set, "pointer", p, "holder", holder)
			claimed := byte(p)
			release := func() {
				// Best-effort and idempotent-ish: revoking the lease
				// deletes the claim key with it. A failure here is not
				// fatal -- the TTL still frees the pointer, it just
				// takes 30s longer.
				rctx, rcancel := context.WithTimeout(context.Background(), config.OperatorDuration("AMF_POINTER_RELEASE_TIMEOUT"))
				defer rcancel()
				if _, rerr := cli.Revoke(rctx, lease.ID); rerr != nil {
					log.Warn("amf: pointer lease revoke failed — falling back to TTL expiry",
						"pointer", claimed, "err", rerr)
				} else {
					log.Info("amf: AMF-set pointer released",
						"region", region, "set", set, "pointer", claimed)
				}
				cli.Close()
			}
			return claimed, release, nil
		}
	}
	cli.Close()
	return 0, nil, errors.New("pointerclaim: all 64 pointers claimed in this AMF set")
}
