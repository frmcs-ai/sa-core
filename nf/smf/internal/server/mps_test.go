// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Multimedia Priority Service subscription (TS 23.501 §5.16.6): an
// MPS-subscribed UE's session default flow gets prioritized ARP.
package server

import (
	"testing"

	"github.com/makemytechnology/mmt-studio-core/nf/smf/internal/client"
)

func TestQosDefaults_MPSPriority(t *testing.T) {
	// Baseline: no MPS ⇒ default ARP level 8 kept.
	q := qosDefaults{ambrUL: "100 Mbps", ambrDL: "100 Mbps", fiveQI: 9, arpLevel: 8}
	q.apply(client.DnnConfig{})
	if q.arpLevel != 8 {
		t.Fatalf("no-MPS ARP level = %d, want 8 (unchanged)", q.arpLevel)
	}

	// MPS subscription ⇒ elevated to the MPS band (level 5).
	q = qosDefaults{ambrUL: "100 Mbps", ambrDL: "100 Mbps", fiveQI: 9, arpLevel: 8}
	q.apply(client.DnnConfig{MissionCritical: &client.MissionCriticalSub{Mps: true}})
	if q.arpLevel != mpsARPLevel {
		t.Fatalf("MPS ARP level = %d, want %d (TS 23.501 §5.16.6)", q.arpLevel, mpsARPLevel)
	}

	// MPS never demotes a stronger subscribed priority (level 2).
	strong := struct {
		FiveQi        int `json:"5qi"`
		PriorityLevel int `json:"priorityLevel,omitempty"`
	}{FiveQi: 65, PriorityLevel: 2}
	q = qosDefaults{ambrUL: "100 Mbps", ambrDL: "100 Mbps", fiveQI: 9, arpLevel: 8}
	q.apply(client.DnnConfig{
		FiveGQosProfile: &strong,
		MissionCritical: &client.MissionCriticalSub{Mps: true},
	})
	if q.arpLevel != 2 {
		t.Fatalf("MPS over a stronger level = %d, want 2 (elevate-only)", q.arpLevel)
	}
}
