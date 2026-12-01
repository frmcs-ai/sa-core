// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// capacity.go — the NWDAF-driven Relative AMF Capacity loop. A
// lifecycle component polls Nnwdaf_AnalyticsInfo (TS 29.520 §4.3.2.2,
// event NF_LOAD for nfType AMF — TS 23.288 §6.5) at a modest fixed
// period, inverts the 0..100 load level onto the TS 38.413 §9.3.1.32
// Relative AMF Capacity range (INTEGER 0..255), and pushes the value
// into the NGAP server, which re-broadcasts it to connected gNBs via
// AMF Configuration Update (§8.7.3) and folds it into every later NG
// Setup Response. Without AMF_NWDAF_ENDPOINT the component is never
// built — the configured static capacity stays, byte-identical.
package amf

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/nnwdaf"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/lifecycle"
)

// capacityPollPeriod is an operational constant (no spec value exists
// for an analytics consumption cadence): frequent enough that a load
// swing reaches the gNBs within a minute, rare enough to be noise on
// the NWDAF.
var capacityPollPeriod = config.OperatorDuration("AMF_CAPACITY_POLL_PERIOD")

// capacityUpdater is the slim NGAP surface the poller drives —
// *ngap.Server implements it; tests fake it.
type capacityUpdater interface {
	UpdateRelativeCapacity(v uint8) (int, error)
}

// nfLoadSource is the slim NWDAF surface — *nnwdaf.Client implements
// it; tests fake it.
type nfLoadSource interface {
	GetNFLoad(ctx context.Context) (*nnwdaf.NFLoad, error)
}

// capacityPoller is the lifecycle.Component running the loop.
type capacityPoller struct {
	src    nfLoadSource
	dst    capacityUpdater
	period time.Duration
	log    *slog.Logger

	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
}

func newCapacityPoller(src nfLoadSource, dst capacityUpdater, period time.Duration, log *slog.Logger) *capacityPoller {
	if period <= 0 {
		period = capacityPollPeriod
	}
	if log == nil {
		log = slog.Default()
	}
	return &capacityPoller{src: src, dst: dst, period: period, log: log}
}

// Name implements lifecycle.Component.
func (p *capacityPoller) Name() string { return "nwdaf-capacity" }

// Start launches the poll loop. One immediate poll runs first so a
// fresh replica converges without waiting a full period.
func (p *capacityPoller) Start(_ context.Context) error {
	ctx, cancel := context.WithCancel(context.Background())
	p.mu.Lock()
	p.cancel = cancel
	p.done = make(chan struct{})
	done := p.done
	p.mu.Unlock()
	go func() {
		defer close(done)
		p.pollOnce(ctx)
		t := time.NewTicker(p.period)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				p.pollOnce(ctx)
			}
		}
	}()
	return nil
}

// Stop implements lifecycle.Component.
func (p *capacityPoller) Stop(ctx context.Context) error {
	p.mu.Lock()
	cancel, done := p.cancel, p.done
	p.mu.Unlock()
	if cancel == nil {
		return nil
	}
	cancel()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// pollOnce fetches the NF_LOAD analytics and applies the derived
// capacity. Best-effort: an unreachable NWDAF leaves the last applied
// (or configured) capacity standing.
func (p *capacityPoller) pollOnce(ctx context.Context) {
	rctx, cancel := context.WithTimeout(ctx, config.OperatorDuration("AMF_CAPACITY_REQUEST_TIMEOUT"))
	defer cancel()
	load, err := p.src.GetNFLoad(rctx)
	if err != nil {
		p.log.Warn("amf: NWDAF NF_LOAD poll failed — capacity unchanged", "err", err)
		return
	}
	cap8 := capacityFromLoad(load.LoadLevel)
	n, err := p.dst.UpdateRelativeCapacity(cap8)
	if err != nil {
		p.log.Warn("amf: capacity update failed", "err", err)
		return
	}
	if n > 0 {
		p.log.Info("amf: Relative AMF Capacity updated from NWDAF NF_LOAD",
			"loadLevel", load.LoadLevel, "confidence", load.Confidence,
			"capacity", cap8, "gnbsUpdated", n)
	}
}

// capacityFromLoad inverts the NWDAF load level (0..100, TS 23.288
// §6.5) onto the Relative AMF Capacity range (0..255, TS 38.413
// §9.3.1.32): an idle AMF advertises 255, a saturated one 0.
// Out-of-range load levels clamp.
func capacityFromLoad(loadLevel int) uint8 {
	if loadLevel <= 0 {
		return 255
	}
	if loadLevel >= 100 {
		return 0
	}
	return uint8((100 - loadLevel) * 255 / 100)
}

var _ lifecycle.Component = (*capacityPoller)(nil)
