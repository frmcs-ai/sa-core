// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package logger

import (
	"context"
	"fmt"
	"log/slog"
	"reflect"
	"sync"
	"time"
)

// Entry is one captured log record held in the in-memory ring buffer.
// It is the redacted, post-processing view — PII has already been
// tokenized before it reaches the buffer, so the debug endpoint is
// safe to expose on an operator network.
type Entry struct {
	Seq       int64          `json:"seq"`
	Time      time.Time      `json:"time"`
	Level     string         `json:"level"`
	Component string         `json:"component,omitempty"`
	TraceID   string         `json:"traceId,omitempty"`
	Message   string         `json:"msg"`
	Attrs     map[string]any `json:"attrs,omitempty"`
}

// ringBuffer is a bounded, drop-oldest store of recent log entries. It
// is the backing store for the debug "recent logs" endpoint: when full
// the oldest entry is overwritten so the most recent context always
// survives, which is what an operator needs mid-incident.
type ringBuffer struct {
	mu      sync.RWMutex
	entries []Entry
	head    int   // next write position
	size    int   // number of valid entries (<= cap)
	seq     int64 // monotonic sequence counter
	dropped int64 // entries overwritten before being read out
}

func newRingBuffer(capacity int) *ringBuffer {
	if capacity <= 0 {
		capacity = 4096
	}
	return &ringBuffer{entries: make([]Entry, capacity)}
}

// add appends an entry, stamping its sequence number. O(1); never
// blocks a producer.
func (b *ringBuffer) add(e Entry) {
	e = boundedEntry(e)
	b.mu.Lock()
	b.seq++
	e.Seq = b.seq
	if b.size == len(b.entries) {
		b.dropped++ // overwriting an unread slot
	}
	b.entries[b.head] = e
	b.head = (b.head + 1) % len(b.entries)
	if b.size < len(b.entries) {
		b.size++
	}
	b.mu.Unlock()
}

// RecentFilter narrows a query against the ring buffer.
type RecentFilter struct {
	// AfterSeq returns only entries with Seq > AfterSeq (0 = from the
	// oldest retained). Lets a poller resume without duplicates.
	AfterSeq int64
	// MinLevel drops entries below this level (zero value = all).
	MinLevel slog.Level
	// Component, when non-empty, keeps only that component's entries.
	Component string
	// TraceID, when non-empty, keeps only that correlation's entries.
	TraceID string
	// Limit caps the number returned (0 = no cap). The most recent
	// matching entries are returned.
	Limit int
}

// recent returns matching entries in chronological (oldest-first)
// order. It snapshots under a read lock so producers never block on a
// slow reader.
func (b *ringBuffer) recent(f RecentFilter) []Entry {
	b.mu.RLock()
	if b.size == 0 {
		b.mu.RUnlock()
		return nil
	}
	snapshot := make([]Entry, b.size)
	start := (b.head - b.size + len(b.entries)) % len(b.entries)
	for i := 0; i < b.size; i++ {
		snapshot[i] = b.entries[(start+i)%len(b.entries)]
	}
	b.mu.RUnlock()

	out := make([]Entry, 0, len(snapshot))
	for _, e := range snapshot {
		if e.Seq <= f.AfterSeq {
			continue
		}
		if levelValue(e.Level) < f.MinLevel {
			continue
		}
		if f.Component != "" && e.Component != f.Component {
			continue
		}
		if f.TraceID != "" && e.TraceID != f.TraceID {
			continue
		}
		out = append(out, e)
	}
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[len(out)-f.Limit:]
	}
	return out
}

const (
	maxBufferedMessageBytes = 4096
	maxBufferedValueBytes   = 2048
	maxBufferedAttrs        = 64
)

func boundedEntry(entry Entry) Entry {
	entry.Message = truncateBufferedString(entry.Message, maxBufferedMessageBytes)
	if len(entry.Attrs) == 0 {
		return entry
	}
	attrs := make(map[string]any, min(len(entry.Attrs), maxBufferedAttrs))
	count := 0
	for key, value := range entry.Attrs {
		if count == maxBufferedAttrs {
			break
		}
		attrs[truncateBufferedString(key, 128)] = boundedAttributeValue(value)
		count++
	}
	if len(entry.Attrs) > maxBufferedAttrs {
		attrs["log_attrs_truncated"] = len(entry.Attrs) - maxBufferedAttrs
	}
	entry.Attrs = attrs
	return entry
}

func boundedAttributeValue(value any) any {
	switch typed := value.(type) {
	case string:
		return truncateBufferedString(typed, maxBufferedValueBytes)
	case []byte:
		return fmt.Sprintf("<%d bytes>", len(typed))
	case error:
		return truncateBufferedString(typed.Error(), maxBufferedValueBytes)
	case fmt.Stringer:
		return truncateBufferedString(typed.String(), maxBufferedValueBytes)
	}
	reflected := reflect.ValueOf(value)
	if reflected.IsValid() {
		switch reflected.Kind() {
		case reflect.Array, reflect.Slice, reflect.Map:
			return fmt.Sprintf("<%T len=%d>", value, reflected.Len())
		}
	}
	return value
}

func truncateBufferedString(value string, maximum int) string {
	if len(value) <= maximum {
		return value
	}
	end := maximum
	for end > 0 && (value[end]&0xc0) == 0x80 {
		end--
	}
	return value[:end] + "…"
}

func (b *ringBuffer) clear() {
	b.mu.Lock()
	b.head, b.size = 0, 0
	b.mu.Unlock()
}

func (b *ringBuffer) stats() (size, capacity int, dropped, lastSeq int64) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.size, len(b.entries), b.dropped, b.seq
}

// bufferTap is a slog.Handler middleware that copies each record into
// the ring buffer, then forwards it to the inner handler. It sits
// AFTER redaction in the chain, so captured entries are already
// PII-safe. It accumulates bound attributes (from With/WithGroup) so
// buffer entries are complete even when fields were bound on the
// logger rather than passed per-call.
type bufferTap struct {
	inner slog.Handler
	buf   *ringBuffer
	bound []slog.Attr
	group string
}

func newBufferTap(inner slog.Handler, buf *ringBuffer) *bufferTap {
	return &bufferTap{inner: inner, buf: buf}
}

func (h *bufferTap) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

func (h *bufferTap) Handle(ctx context.Context, r slog.Record) error {
	e := Entry{
		Time:    r.Time,
		Level:   r.Level.String(),
		Message: r.Message,
		Attrs:   map[string]any{},
	}
	if t, ok := TraceFromContext(ctx); ok {
		e.TraceID = t
	}
	collect := func(a slog.Attr) {
		switch a.Key {
		case "component":
			e.Component = a.Value.String()
		case "trace_id":
			if e.TraceID == "" {
				e.TraceID = a.Value.String()
			}
		default:
			e.Attrs[a.Key] = a.Value.Any()
		}
	}
	for _, a := range h.bound {
		collect(a)
	}
	r.Attrs(func(a slog.Attr) bool { collect(a); return true })
	if len(e.Attrs) == 0 {
		e.Attrs = nil
	}
	h.buf.add(e)
	return h.inner.Handle(ctx, r)
}

func (h *bufferTap) WithAttrs(attrs []slog.Attr) slog.Handler {
	nb := make([]slog.Attr, 0, len(h.bound)+len(attrs))
	nb = append(nb, h.bound...)
	nb = append(nb, attrs...)
	return &bufferTap{inner: h.inner.WithAttrs(attrs), buf: h.buf, bound: nb, group: h.group}
}

func (h *bufferTap) WithGroup(name string) slog.Handler {
	return &bufferTap{inner: h.inner.WithGroup(name), buf: h.buf, bound: h.bound, group: name}
}
