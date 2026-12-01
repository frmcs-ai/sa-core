// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package advisor turns knowledge about FUTURE load into bounded
// pre-warm proposals, and turns scaling history into explanations.
//
// # WHY A RAILWAY CORE CAN PREDICT WHEN A PUBLIC ONE CANNOT
//
// Autoscaling on observed saturation is reactive by construction. The
// loop is: sustain window (90s) + cooldown (3 min) + pod start +
// pointer lease + NG Setup — roughly FIVE MINUTES from load arriving to
// capacity serving it. For a public network that is simply the cost of
// doing business, because nobody knows what subscribers will do next.
//
// A railway network is different in a way that matters: **the load is
// scheduled**. A timetable says that at 07:42 a service enters a given
// area, and its cab radios, on-board units and consist devices will
// attach. That is not a forecast extrapolated from a noisy time series
// — it is a published plan, usually with hours of notice. Predicting
// from it is arithmetic, not machine learning, and it is right for the
// same reason the timetable is right.
//
// # WHAT THIS PACKAGE MAY AND MAY NOT DO
//
// It emits Proposals, and a Proposal can do exactly one thing: raise
// the autoscaler's minimum replica FLOOR, for a bounded window, within
// bounds the operator already set (platform/autoscale). It cannot
// scale down, cannot exceed Max or the protocol HardMax, and cannot
// override a refusal — if the binding resource says replicas will not
// help, they are still not added.
//
// So a wrong prediction costs money, never an outage. That asymmetry
// is the entire safety argument for letting a forecast influence a core
// network at all, and it is why the deterministic governor remains the
// only thing that acts.
package advisor

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"
)

// Movement is one scheduled arrival of devices into an area.
//
// Deliberately about DEVICES rather than trains: a service may bring a
// cab radio, several on-board units and a maintenance terminal, and it
// is the device count the core cares about. The operator's timetable
// export is expected to do that expansion.
type Movement struct {
	// ID is the service or path identifier, echoed into the proposal's
	// evidence so an operator can trace a pre-warm back to a train.
	ID string `json:"id"`

	// Area is the tracking area / region the devices attach in. Used to
	// scope a proposal to the core serving that geography.
	Area string `json:"area"`

	// From is when devices begin attaching; Until is when they leave.
	From  time.Time `json:"from"`
	Until time.Time `json:"until"`

	// Devices is how many attach. This is the number that drives
	// everything downstream.
	Devices int `json:"devices"`

	// Kind is free-text ("scheduled", "extra", "engineering"). Carried
	// into evidence only — the predictor treats all kinds alike,
	// because an unscheduled service still brings real devices.
	Kind string `json:"kind,omitempty"`
}

// window reports whether the movement overlaps [start, end).
func (m Movement) window(start, end time.Time) bool {
	return m.From.Before(end) && m.Until.After(start)
}

// Timetable is a set of movements, held sorted by start time.
type Timetable struct {
	movements []Movement
}

// NewTimetable builds a timetable, sorting and validating entries.
// Movements with a non-positive device count or an inverted window are
// rejected rather than silently ignored: a timetable that quietly
// drops rows would under-predict, and under-prediction is the failure
// this package exists to avoid.
func NewTimetable(ms []Movement) (*Timetable, error) {
	out := make([]Movement, 0, len(ms))
	for i, m := range ms {
		if m.Devices <= 0 {
			return nil, fmt.Errorf("advisor: movement %d (%q): Devices must be > 0", i, m.ID)
		}
		if !m.Until.After(m.From) {
			return nil, fmt.Errorf("advisor: movement %d (%q): Until must be after From", i, m.ID)
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].From.Before(out[j].From) })
	return &Timetable{movements: out}, nil
}

// LoadTimetable reads a JSON array of movements.
func LoadTimetable(r io.Reader) (*Timetable, error) {
	var ms []Movement
	if err := json.NewDecoder(r).Decode(&ms); err != nil {
		return nil, fmt.Errorf("advisor: decode timetable: %w", err)
	}
	return NewTimetable(ms)
}

// LoadTimetableFile reads a timetable from disk and reports the file's
// modification time, so a caller can cheaply detect a revised plan
// without re-parsing on every tick.
func LoadTimetableFile(path string) (*Timetable, time.Time, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("advisor: stat timetable: %w", err)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("advisor: open timetable: %w", err)
	}
	defer f.Close()
	tt, err := LoadTimetable(f)
	if err != nil {
		return nil, time.Time{}, err
	}
	return tt, fi.ModTime(), nil
}

// FileReloader returns a Config.Reload hook that re-reads path only
// when its modification time changes.
//
// Returning (nil, nil) for "unchanged" is deliberate: the alternative
// — re-parsing every tick — turns a timetable of any size into steady
// CPU for no benefit, and an operator revising a plan changes the file.
func FileReloader(path string) func() (*Timetable, error) {
	var lastMod time.Time
	return func() (*Timetable, error) {
		fi, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("advisor: stat timetable: %w", err)
		}
		if !fi.ModTime().After(lastMod) {
			return nil, nil
		}
		tt, mod, err := LoadTimetableFile(path)
		if err != nil {
			// Do NOT advance lastMod: a broken edit must be retried on
			// the next tick, not swallowed until the file changes again.
			return nil, err
		}
		lastMod = mod
		return tt, nil
	}
}

// Len returns the movement count.
func (t *Timetable) Len() int { return len(t.movements) }

// Between returns movements overlapping [start, end), optionally
// filtered to one area. An empty area matches everything, which is the
// right default for a core serving a whole region.
func (t *Timetable) Between(start, end time.Time, area string) []Movement {
	var out []Movement
	for _, m := range t.movements {
		if !m.window(start, end) {
			continue
		}
		if area != "" && !strings.EqualFold(m.Area, area) {
			continue
		}
		out = append(out, m)
	}
	return out
}

// PeakDevices returns the largest number of devices concurrently
// present in [start, end), and the movements contributing to that peak.
//
// Concurrency matters, not the total: twenty services spread across an
// hour need far less core than five arriving together. The sweep below
// evaluates every movement boundary, which is exact for step functions
// and cheap at timetable sizes.
func (t *Timetable) PeakDevices(start, end time.Time, area string) (int, []Movement) {
	inWindow := t.Between(start, end, area)
	if len(inWindow) == 0 {
		return 0, nil
	}
	// Candidate instants: every movement start inside the window, plus
	// the window start itself (movements already running at that point).
	instants := []time.Time{start}
	for _, m := range inWindow {
		if m.From.After(start) && m.From.Before(end) {
			instants = append(instants, m.From)
		}
	}

	best, bestAt := 0, start
	for _, at := range instants {
		n := 0
		for _, m := range inWindow {
			if !m.From.After(at) && m.Until.After(at) {
				n += m.Devices
			}
		}
		if n > best {
			best, bestAt = n, at
		}
	}
	var contributing []Movement
	for _, m := range inWindow {
		if !m.From.After(bestAt) && m.Until.After(bestAt) {
			contributing = append(contributing, m)
		}
	}
	return best, contributing
}
