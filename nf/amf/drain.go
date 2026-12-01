// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// drain.go — the AMF's graceful-shutdown component.
//
// ORDERING IS THE WHOLE TRICK. lifecycle.Manager stops components in
// REVERSE registration order, so this must be registered AFTER the
// NGAP server to be stopped BEFORE it. Registered the other way round,
// the listener would already be closed and there would be nobody left
// to tell the RAN anything — which is precisely the abrupt teardown
// this exists to prevent.
//
// Start is a no-op: all the work is in Stop. That is unusual enough to
// state plainly — this component exists only to occupy a slot in the
// shutdown order.
package amf

import (
	"context"
	"log/slog"
	"net/netip"
	"time"

	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/ngap"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// drainComponent runs the NGAP drain and releases the AMF pointer.
type drainComponent struct {
	srv       *ngap.Server
	endpoints []netip.Addr
	deadline  time.Duration
	// releasePointer revokes the etcd pointer lease. nil when the AMF
	// did not lease one (AMF_POINTER_AUTO unset).
	releasePointer func()
	log            *slog.Logger
}

func newDrainComponent(srv *ngap.Server, endpoints []netip.Addr,
	deadline time.Duration, releasePointer func(), log *slog.Logger) *drainComponent {
	if deadline <= 0 {
		deadline = defaultDrainDeadline
	}
	return &drainComponent{
		srv: srv, endpoints: endpoints, deadline: deadline,
		releasePointer: releasePointer, log: log,
	}
}

// defaultDrainDeadline must stay comfortably inside the pod's
// terminationGracePeriodSeconds (45s in deploy/k8s/base/amf), or
// Kubernetes SIGKILLs mid-drain and the graceful path buys nothing.
var defaultDrainDeadline = config.OperatorDuration("AMF_DRAIN_DEADLINE")

func (d *drainComponent) Name() string { return "ngap-drain" }

// Start does nothing. See the file comment.
func (d *drainComponent) Start(context.Context) error { return nil }

// Stop runs the drain, then releases the pointer.
//
// The pointer is released LAST and unconditionally, including when the
// drain timed out: holding it after the process exits helps nobody,
// and a replacement replica should be able to take it immediately
// rather than waiting out the lease TTL.
func (d *drainComponent) Stop(ctx context.Context) error {
	if d.srv != nil {
		if err := d.srv.Drain(ctx, ngap.DrainConfig{
			Endpoints: d.endpoints,
			Deadline:  d.deadline,
		}); err != nil {
			// Not returned as an error: a drain that ran out of time
			// still did most of its job, and reporting failure here
			// would mark an otherwise clean shutdown as broken.
			d.log.Warn("amf: drain did not fully settle — shutting down anyway",
				"err", err, "inFlight", d.srv.InFlight())
		}
	}
	if d.releasePointer != nil {
		d.releasePointer()
	}
	return nil
}

// parseDrainEndpoints reads the N2 addresses this AMF should withdraw
// on shutdown. Reuses AMF_N2_TNL_ENDPOINTS when set, since those are by
// definition the endpoints gNBs were told to associate with.
func parseDrainEndpoints(cfg Config) []netip.Addr {
	out := make([]netip.Addr, 0, len(cfg.N2TNLEndpoints))
	for _, ep := range cfg.N2TNLEndpoints {
		if ep.IP.IsValid() {
			out = append(out, ep.IP)
		}
	}
	return out
}
