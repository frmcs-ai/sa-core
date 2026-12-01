// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package policy is the NSSF's slice-selection rule engine. Rules
// are loaded from YAML at startup; every NSSelection request is
// resolved as a pure function of (PLMN, TAC, requested NSSAI,
// subscribed NSSAI) against this table.
package policy

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Snssai is the policy-level S-NSSAI representation. Equals the
// generated common.Snssai semantics (sst + optional sd) but uses
// plain strings throughout so the YAML file stays human-readable.
//
// TS 23.003 §28.4 — SST is a single octet (0..255); SD is 3 octets
// when present.
type Snssai struct {
	SST int    `yaml:"sst" json:"sst"`
	SD  string `yaml:"sd,omitempty" json:"sd,omitempty"`
}

// String renders SST[/SD] for log lines.
func (s Snssai) String() string {
	if s.SD == "" {
		return fmt.Sprintf("%d", s.SST)
	}
	return fmt.Sprintf("%d/%s", s.SST, s.SD)
}

// Rule is one entry in the policy table: when a UE attaches with a
// matching TAI and a requested-NSSAI subset that intersects
// AllowSubscribed, return AllowedNssai. TargetAmfSet, when present,
// is the GUAMI prefix the NSSF asks the AMF to redirect to (used to
// route slice-specific UEs to dedicated AMF sets).
type Rule struct {
	// Match — at least one of these must hold for the rule to fire.
	// All listed PLMNs OR all listed TACs are exact-match.
	Plmns []string `yaml:"plmns" json:"plmns"`
	Tacs  []string `yaml:"tacs,omitempty" json:"tacs,omitempty"`

	// Slice-aware filter — at least one requested S-NSSAI must
	// intersect with WhenRequestedAny. Empty = match any request.
	WhenRequestedAny []Snssai `yaml:"whenRequestedAny,omitempty" json:"whenRequestedAny,omitempty"`

	// Result.
	AllowedNssai []Snssai `yaml:"allowedNssai" json:"allowedNssai"`
	TargetAmfSet string   `yaml:"targetAmfSet,omitempty" json:"targetAmfSet,omitempty"`
}

// Policy is the operator's full slice-selection ruleset. The first
// matching rule wins (declaration order matters).
type Policy struct {
	// Default applies when no rule matches. If Default itself is
	// empty, the NSSF returns 403 Forbidden (TS 29.531 §6.1.7.3
	// causeNoNetworkSliceAvailable).
	Default []Snssai `yaml:"default" json:"default"`

	// Rules in declaration order.
	Rules []Rule `yaml:"rules" json:"rules"`
}

// Load reads policy from a YAML file.
func Load(path string) (*Policy, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("policy: read %s: %w", path, err)
	}
	var p Policy
	if err := yaml.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("policy: parse %s: %w", path, err)
	}
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("policy: validate %s: %w", path, err)
	}
	return &p, nil
}

// validate checks a single policy S-NSSAI against the S-NSSAI encoding
// rules so a non-conformant operator table is rejected at load, not
// silently mis-matched at request time.
//
// TS 29.571 V19.6.0 §5.4.4.2 (Snssai): "sst" is an integer 0..255; "sd"
// is a 3-octet string (pattern "^[A-Fa-f0-9]{6}$") that "shall be absent
// if no SD value is associated with the SST".
//
// TS 23.003 V19.6.0 §28.4.2: "The SD field has a reserved value 'no SD
// value associated with the SST' defined as hexadecimal FFFFFF. In
// certain protocols, the SD field is not included to indicate that no SD
// value is associated with the SST." — so no-SD is expressed by OMITTING
// sd; the reserved value FFFFFF must never be written as a literal SD.
func (s Snssai) validate() error {
	if s.SST < 0 || s.SST > 255 {
		return fmt.Errorf("sst=%d out of range 0..255", s.SST)
	}
	if s.SD == "" {
		return nil // no-SD: sd omitted (TS 23.003 §28.4.2)
	}
	sd := strings.ToLower(s.SD)
	if len(sd) != 6 {
		return fmt.Errorf("sd %q must be 6 hex digits (TS 29.571 §5.4.4.2)", s.SD)
	}
	if _, err := strconv.ParseUint(sd, 16, 24); err != nil {
		return fmt.Errorf("sd %q is not hexadecimal (TS 29.571 §5.4.4.2)", s.SD)
	}
	if sd == "ffffff" {
		return fmt.Errorf("sd FFFFFF is the reserved no-SD value; omit sd to mean no-SD (TS 23.003 §28.4.2)")
	}
	return nil
}

// Validate sanity-checks the loaded policy.
func (p *Policy) Validate() error {
	for i, r := range p.Rules {
		if len(r.Plmns) == 0 {
			return fmt.Errorf("rule[%d]: plmns is empty", i)
		}
		if len(r.AllowedNssai) == 0 {
			return fmt.Errorf("rule[%d]: allowedNssai is empty", i)
		}
		for j, s := range r.AllowedNssai {
			if err := s.validate(); err != nil {
				return fmt.Errorf("rule[%d].allowedNssai[%d]: %w", i, j, err)
			}
		}
		for j, s := range r.WhenRequestedAny {
			if err := s.validate(); err != nil {
				return fmt.Errorf("rule[%d].whenRequestedAny[%d]: %w", i, j, err)
			}
		}
	}
	for j, s := range p.Default {
		if err := s.validate(); err != nil {
			return fmt.Errorf("default[%d]: %w", j, err)
		}
	}
	return nil
}

// Decision is the NSSF's response to a query.
type Decision struct {
	Allowed      []Snssai
	TargetAmfSet string // empty = no redirect
	Rejected     []Snssai
}

// ErrForbidden is returned by Decide when no rule (and no default)
// matches. The handler maps this to HTTP 403 with
// TS 29.531 §6.1.7.3 cause = NO_NETWORK_SLICE_AVAILABLE.
var ErrForbidden = errors.New("policy: no network slice available")

// Decide is the per-request rule evaluator. plmnHex is the 3-octet
// PLMN ID rendered as "{mcc}{mnc}" decimal (e.g. "20289"); tacHex
// is the TAC as a lowercased hex string. requested is the UE's
// requested NSSAI; subscribed is the UE's subscription-allowed set.
//
// Matching:
//   - rule.Plmns must contain plmnHex
//   - if rule.Tacs is non-empty, it must contain tacHex
//   - if rule.WhenRequestedAny is non-empty, at least one entry in
//     requested must intersect with it
//   - returned Allowed = rule.AllowedNssai INTERSECT subscribed
//     (per TS 29.531 §5.2.2.2.2: only subscribed slices may be allowed)
//
// If no rule fires, the policy.Default is used as the slice set
// (still intersected with subscribed). If both produce an empty
// Allowed set, ErrForbidden.
//
// Rejected is the (requested \ allowed) set — the UE asked for
// slices the NSSF couldn't serve.
func (p *Policy) Decide(plmnHex, tacHex string, requested, subscribed []Snssai) (*Decision, error) {
	plmnHex = strings.ToLower(plmnHex)
	tacHex = strings.ToLower(tacHex)
	for _, r := range p.Rules {
		if !contains(r.Plmns, plmnHex) {
			continue
		}
		if len(r.Tacs) > 0 && !contains(r.Tacs, tacHex) {
			continue
		}
		if len(r.WhenRequestedAny) > 0 && !intersects(requested, r.WhenRequestedAny) {
			continue
		}
		allowed := intersect(r.AllowedNssai, subscribed)
		if len(allowed) == 0 {
			continue
		}
		return &Decision{
			Allowed:      allowed,
			TargetAmfSet: r.TargetAmfSet,
			Rejected:     diff(requested, allowed),
		}, nil
	}
	// Fallback to the Default set.
	if len(p.Default) > 0 {
		allowed := intersect(p.Default, subscribed)
		if len(allowed) > 0 {
			return &Decision{
				Allowed:  allowed,
				Rejected: diff(requested, allowed),
			}, nil
		}
	}
	return nil, ErrForbidden
}

// --- helpers ---

func contains(list []string, want string) bool {
	for _, v := range list {
		if strings.EqualFold(v, want) {
			return true
		}
	}
	return false
}

func snssaiEq(a, b Snssai) bool {
	return a.SST == b.SST && strings.EqualFold(a.SD, b.SD)
}

// intersect returns the elements of a that also appear in b.
func intersect(a, b []Snssai) []Snssai {
	out := make([]Snssai, 0, len(a))
	for _, x := range a {
		for _, y := range b {
			if snssaiEq(x, y) {
				out = append(out, x)
				break
			}
		}
	}
	return out
}

// intersects returns true iff a and b share at least one entry.
func intersects(a, b []Snssai) bool {
	for _, x := range a {
		for _, y := range b {
			if snssaiEq(x, y) {
				return true
			}
		}
	}
	return false
}

// diff returns elements of a NOT in b.
func diff(a, b []Snssai) []Snssai {
	out := make([]Snssai, 0)
	for _, x := range a {
		found := false
		for _, y := range b {
			if snssaiEq(x, y) {
				found = true
				break
			}
		}
		if !found {
			out = append(out, x)
		}
	}
	return out
}
