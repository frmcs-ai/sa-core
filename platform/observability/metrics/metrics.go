// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package metrics

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Registry wraps a *prometheus.Registry with the Go runtime and process
// collectors registered automatically. NFs add their own metrics via
// the embedded Register / MustRegister methods.
type Registry struct {
	*prometheus.Registry
}

// New returns a Registry with go-runtime and process collectors
// pre-registered. Operators get heap / goroutine / GC / cpu / fd
// metrics out of the box; NFs only have to register their own
// procedure-level metrics.
func New() *Registry {
	r := prometheus.NewRegistry()
	r.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
	return &Registry{r}
}

// Handler returns the /metrics HTTP handler bound to this Registry.
// Suitable for mounting on a dedicated metrics port distinct from the
// service port (12-factor / Prometheus scraping convention).
func (r *Registry) Handler() http.Handler {
	return promhttp.HandlerFor(r.Registry, promhttp.HandlerOpts{
		// Surface errors via 500 + body so scrape failures are
		// debuggable in the Prometheus log.
		ErrorHandling: promhttp.ContinueOnError,
	})
}
