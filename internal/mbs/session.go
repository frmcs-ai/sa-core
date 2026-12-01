// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package mbs

import "fmt"

// State is the MBS session lifecycle (TS 23.247 §7.1.1 — session
// create → configure the MB-UPF/RAN shared delivery → active →
// release).
type State int

const (
	StateCreated    State = iota // context created, TMGI allocated
	StateConfigured              // MB-UPF ingress + RAN resources set up
	StateActive                  // shared/broadcast transmission running
	StateReleased                // torn down, TMGI returned to the pool
)

func (s State) String() string {
	switch s {
	case StateCreated:
		return "created"
	case StateConfigured:
		return "configured"
	case StateActive:
		return "active"
	case StateReleased:
		return "released"
	default:
		return fmt.Sprintf("state(%d)", int(s))
	}
}

// Session is an MBS session context (TS 23.247 §7.1). The zero-value
// is not valid; use NewSession. It is a plain value so the MB-SMF can
// persist it to the UDSF (stateless NF invariant) and rebuild the
// allocator's in-use set from the stored TMGIs on recovery.
type Session struct {
	TMGI TMGI `json:"tmgi"`
	// MBSSessionID is the operator/AF-facing session identifier used
	// on the Nmbsmf service (TS 23.247 §6.3.2); distinct from the TMGI
	// which is the RAN/UE-facing group identity.
	MBSSessionID string `json:"mbsSessionId"`
	// AreaSessionID scopes an MBS session to a service area for local
	// broadcast (TS 23.247 §7.1, MBS Service Area); 0 = whole PLMN.
	AreaSessionID uint32 `json:"areaSessionId,omitempty"`
	// FiveQI is the QoS of the shared MBS QoS flow (TS 23.247 §6.6;
	// group voice uses the MC 5QIs, e.g. 65).
	FiveQI int   `json:"5qi"`
	State  State `json:"state"`
	// SSMSource, when set, is the source address of a source-specific
	// multicast MBS session (TS 23.247 §7.1, SSM); empty ⇒ the TMGI
	// is the MBS Session ID (broadcast/ASM).
	SSMSource string `json:"ssmSource,omitempty"`
}

// NewSession creates a session context in StateCreated for an
// already-allocated TMGI.
func NewSession(tmgi TMGI, mbsSessionID string, fiveQI int) Session {
	return Session{TMGI: tmgi, MBSSessionID: mbsSessionID, FiveQI: fiveQI, State: StateCreated}
}

// Advance moves the session forward one lifecycle step. It rejects a
// backwards or skipping transition so a caller can't mark a session
// active before its MB-UPF/RAN resources are configured.
func (s *Session) Advance(to State) error {
	if to != s.State+1 {
		return fmt.Errorf("mbs: illegal transition %s → %s", s.State, to)
	}
	s.State = to
	return nil
}
