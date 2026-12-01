// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// collector.go — Prometheus exposition.
//
// Deliberately a custom Collector rather than a set of Gauges the
// sources push into: saturation is a pull-time question. Collecting on
// scrape means the numbers are as fresh as the scrape and no background
// goroutine has to poll every source on a timer it guessed.
package saturation

import "github.com/prometheus/client_golang/prometheus"

const namespace = "mmt"

var (
	descNFSaturation = prometheus.NewDesc(
		namespace+"_nf_saturation_ratio",
		"Highest utilisation across the NF's bounded resources: 1.0 means the binding resource is at capacity.",
		[]string{"nf", "binding"}, nil,
	)
	descNFLevel = prometheus.NewDesc(
		namespace+"_nf_saturation_level",
		"NF saturation band as an ordinal: 0 ok, 1 watch, 2 hot, 3 saturated.",
		[]string{"nf"}, nil,
	)
	descNFQueued = prometheus.NewDesc(
		namespace+"_nf_saturation_queued_total_units",
		"Total work queued across all of the NF's resources. Rises before utilisation does.",
		[]string{"nf"}, nil,
	)
	descSrcUtil = prometheus.NewDesc(
		namespace+"_nf_resource_utilization_ratio",
		"Per-resource utilisation (used/capacity). Absent for resources with no known ceiling.",
		[]string{"nf", "resource"}, nil,
	)
	descSrcUsed = prometheus.NewDesc(
		namespace+"_nf_resource_used",
		"Per-resource units currently in use.",
		[]string{"nf", "resource", "unit"}, nil,
	)
	descSrcCapacity = prometheus.NewDesc(
		namespace+"_nf_resource_capacity",
		"Per-resource ceiling. Zero means unbounded or unknown.",
		[]string{"nf", "resource", "unit"}, nil,
	)
	descSrcQueued = prometheus.NewDesc(
		namespace+"_nf_resource_queued",
		"Per-resource work waiting for access.",
		[]string{"nf", "resource", "unit"}, nil,
	)
	descSrcBounded = prometheus.NewDesc(
		namespace+"_nf_resource_bounded",
		"1 when the resource has a known ceiling, 0 when the NF cannot tell how close to its limit it is.",
		[]string{"nf", "resource"}, nil,
	)
)

// Collector exposes a Registry to Prometheus. Implements
// prometheus.Collector.
type Collector struct{ reg *Registry }

// NewCollector wraps a saturation Registry for Prometheus.
func NewCollector(r *Registry) *Collector { return &Collector{reg: r} }

func (c *Collector) Describe(ch chan<- *prometheus.Desc) {
	ch <- descNFSaturation
	ch <- descNFLevel
	ch <- descNFQueued
	ch <- descSrcUtil
	ch <- descSrcUsed
	ch <- descSrcCapacity
	ch <- descSrcQueued
	ch <- descSrcBounded
}

func (c *Collector) Collect(ch chan<- prometheus.Metric) {
	rep := c.reg.Snapshot()
	nf := rep.NF

	// The binding label carries the diagnosis into the alert. An alert
	// that fires with binding="udsf-pool" is actionable; one that fires
	// on a bare ratio sends someone to a dashboard first.
	binding := rep.Binding
	if binding == "" {
		binding = "none"
	}
	ch <- prometheus.MustNewConstMetric(descNFSaturation, prometheus.GaugeValue, rep.Saturation, nf, binding)
	ch <- prometheus.MustNewConstMetric(descNFLevel, prometheus.GaugeValue, float64(rep.Level.Severity()), nf)
	ch <- prometheus.MustNewConstMetric(descNFQueued, prometheus.GaugeValue, rep.TotalQueued, nf)

	for _, s := range rep.Sources {
		unit := s.Unit
		if unit == "" {
			unit = "units"
		}
		bounded := 0.0
		if s.Bounded {
			bounded = 1.0
			// Only emit a utilisation series when there is a real
			// denominator. Emitting 0 for an unbounded resource would
			// read as "idle" on every dashboard that sums or averages.
			ch <- prometheus.MustNewConstMetric(descSrcUtil, prometheus.GaugeValue, s.Utilization, nf, s.Name)
		}
		ch <- prometheus.MustNewConstMetric(descSrcBounded, prometheus.GaugeValue, bounded, nf, s.Name)
		ch <- prometheus.MustNewConstMetric(descSrcUsed, prometheus.GaugeValue, s.Used, nf, s.Name, unit)
		ch <- prometheus.MustNewConstMetric(descSrcCapacity, prometheus.GaugeValue, s.Capacity, nf, s.Name, unit)
		ch <- prometheus.MustNewConstMetric(descSrcQueued, prometheus.GaugeValue, s.Queued, nf, s.Name, unit)
	}
}
