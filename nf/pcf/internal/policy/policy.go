// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package policy loads and evaluates the PCF's SM policy rules.
//
// The rules are operator-authored YAML (a ConfigMap in K8s), first
// match wins, with a mandatory default — mirroring the NSSF's
// policy engine. A rule yields the session-rule ingredients of
// TS 29.512 §5.6.2.7: authorized Session-AMBR and authorized
// default QoS (5QI + ARP), plus the charging method switches of
// TS 29.512 §4.2.2.3.2 (online / offline).
package policy

import (
	"errors"
	"fmt"
	"os"
	"regexp"

	"gopkg.in/yaml.v3"
)

// bitRateRe mirrors TS 29.571 §5.5.2 BitRate.
var bitRateRe = regexp.MustCompile(`^\d+(\.\d+)? (bps|Kbps|Mbps|Gbps|Tbps)$`)

// Snssai is the policy-side S-NSSAI (TS 23.003 §28.4: SST octet,
// optional 3-octet SD as 6 hex chars).
type Snssai struct {
	SST int    `yaml:"sst"`
	SD  string `yaml:"sd"`
}

// Ambr is a session AMBR pair (TS 29.571 §5.5.4.2).
type Ambr struct {
	Uplink   string `yaml:"uplink"`
	Downlink string `yaml:"downlink"`
}

// Qos carries the authorized default QoS ingredients
// (TS 29.512 §5.6.2.34: 5QI + ARP priority).
type Qos struct {
	FiveQi   int `yaml:"fiveQi"`
	ArpLevel int `yaml:"arpLevel"`
}

// PccRule is an operator-authored static PCC rule (TS 29.512
// §5.6.2.6): SDF flow descriptions plus the QoS-data ingredients
// (§5.6.2.8) the PCF folds into the SmPolicyDecision's "pccRules" /
// "qosDecs" maps. GBR attributes present ⇒ the SMF binds the rule to
// a GBR QoS flow.
type PccRule struct {
	// RuleID becomes the pccRuleId map key. Mandatory, unique per rule.
	RuleID string `yaml:"ruleId"`
	// Precedence is the SDF-template evaluation order (TS 29.512
	// §5.6.2.6 "precedence") — lower value evaluated first.
	Precedence int `yaml:"precedence"`
	// FlowDescs are IPFilterRule flow descriptions ("permit out 17
	// from 10.60.0.5 to any 5004"), 1..2 entries (UL and/or DL).
	FlowDescs []string `yaml:"flowDescs"`
	FiveQi    int      `yaml:"fiveQi"`
	MaxbrUl   string   `yaml:"maxbrUl"`
	MaxbrDl   string   `yaml:"maxbrDl"`
	GbrUl     string   `yaml:"gbrUl"`
	GbrDl     string   `yaml:"gbrDl"`
}

// Rule matches a PDU session and yields its session rule. Empty
// match fields are wildcards; first matching rule wins.
type Rule struct {
	// Dnn matches the requested DNN exactly. Empty = any.
	Dnn string `yaml:"dnn"`
	// Snssai matches the slice. Nil = any.
	Snssai *Snssai `yaml:"snssai"`

	SessAmbr Ambr `yaml:"sessAmbr"`
	Qos      Qos  `yaml:"qos"`
	// Online / Offline select the charging method
	// (TS 29.512 §4.2.2.3.2).
	Online  bool `yaml:"online"`
	Offline bool `yaml:"offline"`
	// PccRules are static dynamic-QoS rules provisioned alongside the
	// session rule (TS 29.512 §5.6.2.6). Optional.
	PccRules []PccRule `yaml:"pccRules"`
}

// Policy is the loaded rule set.
type Policy struct {
	// Default applies when no rule matches. Mandatory.
	Default Rule   `yaml:"default"`
	Rules   []Rule `yaml:"rules"`
}

// ErrForbidden is returned by Decide when the matched rule (or
// default) explicitly denies the session. Reserved for a future
// "deny" rule action; today Load guarantees a usable default.
var ErrForbidden = errors.New("policy: session forbidden")

// Load parses and validates the YAML policy at path.
func Load(path string) (*Policy, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("policy: read %s: %w", path, err)
	}
	var p Policy
	if err := yaml.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("policy: parse %s: %w", path, err)
	}
	if err := p.validate(); err != nil {
		return nil, fmt.Errorf("policy: %s: %w", path, err)
	}
	return &p, nil
}

func (p *Policy) validate() error {
	if err := validateRule("default", p.Default); err != nil {
		return err
	}
	for i, r := range p.Rules {
		if err := validateRule(fmt.Sprintf("rules[%d]", i), r); err != nil {
			return err
		}
	}
	return nil
}

func validateRule(where string, r Rule) error {
	if !bitRateRe.MatchString(r.SessAmbr.Uplink) {
		return fmt.Errorf("%s: sessAmbr.uplink %q is not a TS 29.571 BitRate", where, r.SessAmbr.Uplink)
	}
	if !bitRateRe.MatchString(r.SessAmbr.Downlink) {
		return fmt.Errorf("%s: sessAmbr.downlink %q is not a TS 29.571 BitRate", where, r.SessAmbr.Downlink)
	}
	if r.Qos.FiveQi < 0 || r.Qos.FiveQi > 255 {
		return fmt.Errorf("%s: qos.fiveQi %d outside 0..255", where, r.Qos.FiveQi)
	}
	if r.Qos.ArpLevel < 1 || r.Qos.ArpLevel > 15 {
		return fmt.Errorf("%s: qos.arpLevel %d outside 1..15", where, r.Qos.ArpLevel)
	}
	if s := r.Snssai; s != nil {
		if s.SST < 0 || s.SST > 255 {
			return fmt.Errorf("%s: snssai.sst %d outside 0..255", where, s.SST)
		}
		if s.SD != "" && !regexp.MustCompile(`^[A-Fa-f0-9]{6}$`).MatchString(s.SD) {
			return fmt.Errorf("%s: snssai.sd %q is not 6 hex chars", where, s.SD)
		}
	}
	for i, pr := range r.PccRules {
		if err := validatePccRule(fmt.Sprintf("%s.pccRules[%d]", where, i), pr); err != nil {
			return err
		}
	}
	return nil
}

// validatePccRule checks a static PCC rule's shape against the
// TS 29.512 §5.6.2.6 / §5.6.2.8 attribute constraints the SMF relies
// on: a rule id, 1..2 flow descriptions, a 5QI, and BitRate-typed
// MBR/GBR values (GBR optional — absent ⇒ non-GBR flow).
func validatePccRule(where string, pr PccRule) error {
	if pr.RuleID == "" {
		return fmt.Errorf("%s: ruleId is mandatory", where)
	}
	if pr.Precedence < 0 || pr.Precedence > 255 {
		return fmt.Errorf("%s: precedence %d outside 0..255", where, pr.Precedence)
	}
	if len(pr.FlowDescs) < 1 || len(pr.FlowDescs) > 2 {
		return fmt.Errorf("%s: flowDescs needs 1..2 entries, got %d", where, len(pr.FlowDescs))
	}
	if pr.FiveQi < 1 || pr.FiveQi > 255 {
		return fmt.Errorf("%s: fiveQi %d outside 1..255", where, pr.FiveQi)
	}
	for name, v := range map[string]string{
		"maxbrUl": pr.MaxbrUl, "maxbrDl": pr.MaxbrDl,
		"gbrUl": pr.GbrUl, "gbrDl": pr.GbrDl,
	} {
		if v != "" && !bitRateRe.MatchString(v) {
			return fmt.Errorf("%s: %s %q is not a TS 29.571 BitRate", where, name, v)
		}
	}
	return nil
}

// Decide returns the rule for (dnn, snssai) — first match wins,
// falling back to the default.
func (p *Policy) Decide(dnn string, snssai *Snssai) Rule {
	for _, r := range p.Rules {
		if r.Dnn != "" && r.Dnn != dnn {
			continue
		}
		if r.Snssai != nil {
			if snssai == nil || r.Snssai.SST != snssai.SST || r.Snssai.SD != snssai.SD {
				continue
			}
		}
		return r
	}
	return p.Default
}
