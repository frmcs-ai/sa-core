package pfcp

import (
	"testing"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/pfcp"
	runtime "github.com/makemytechnology/pfcpgen/pkg/runtime"
)

func TestPartialRuleUpdatesPreserveOmittedFieldsAndCloneIsolation(t *testing.T) {
	s := &HandlerSession{}
	rememberCreatedRules(s,
		[]gen.CreatePDR{{PDRID: gen.PacketDetectionRuleID{Value: 1}, Precedence: gen.Precedence{Value: 55}, PDI: gen.PDI{FTEID: &runtime.FTEID{CH: true}}, FARID: &gen.FARID{Value: 9}, QERID: []gen.QERID{{Value: 3}}, URRID: []gen.URRID{{Value: 7}}}},
		[]gen.CreateQER{{QERID: gen.QERID{Value: 3}, QFI: &gen.QFI{Value: 9}, GateStatus: gen.GateStatus{ULGate: 1, DLGate: 1}, MBR: &gen.MBR{UL: 1000, DL: 2000}}},
		[]gen.CreateURR{{URRID: gen.URRID{Value: 7}, MeasurementMethod: gen.MeasurementMethod{DURAT: 1}, ReportingTriggers: gen.ReportingTriggers{Flags: reportingTriggerTIMTH}, TimeThreshold: &gen.TimeThreshold{Seconds: 60}}},
		map[int]uint32{0: 42}, 0x0a000001)
	clone := cloneHandlerSession(s)
	req := &gen.SessionModificationRequest{
		UpdatePDR: []gen.UpdatePDR{{PDRID: gen.PacketDetectionRuleID{Value: 1}, Precedence: &gen.Precedence{Value: 0}}},
		UpdateQER: []gen.UpdateQER{{QERID: gen.QERID{Value: 3}, GateStatus: &gen.GateStatus{ULGate: 0, DLGate: 0}}},
		UpdateURR: []gen.UpdateURR{{URRID: gen.URRID{Value: 7}, TimeThreshold: &gen.TimeThreshold{Seconds: 120}}},
	}
	if err := prepareRuleUpdates(clone, req, nil, 0); err != nil {
		t.Fatal(err)
	}
	p, q, u := req.UpdatePDR[0], req.UpdateQER[0], req.UpdateURR[0]
	if p.Precedence.Value != 0 || p.PDI.FTEID.CH || p.PDI.FTEID.TEID != 42 || p.FARID.Value != 9 || p.QERID[0].Value != 3 || p.URRID[0].Value != 7 {
		t.Fatalf("PDR lost fields: %+v", p)
	}
	if q.QFI.Value != 9 || q.MBR.UL != 1000 || q.MBR.DL != 2000 || q.GateStatus.ULGate != 0 {
		t.Fatalf("QER lost fields: %+v", q)
	}
	if u.MeasurementMethod.DURAT != 1 || u.ReportingTriggers.Flags != reportingTriggerTIMTH || u.TimeThreshold.Seconds != 120 {
		t.Fatalf("URR lost fields: %+v", u)
	}
	if s.pdrRules[1].Precedence.Value != 55 || s.qerRules[3].GateStatus.ULGate != 1 || s.urrRules[7].TimeThreshold.Seconds != 60 {
		t.Fatal("clone mutated original definitions before commit")
	}
}

func TestRuleUpdateRejectsNonexistentIDBeforeMutation(t *testing.T) {
	for _, request := range []*gen.SessionModificationRequest{
		{UpdatePDR: []gen.UpdatePDR{{PDRID: gen.PacketDetectionRuleID{Value: 1}}}},
		{UpdateQER: []gen.UpdateQER{{QERID: gen.QERID{Value: 1}}}},
		{UpdateURR: []gen.UpdateURR{{URRID: gen.URRID{Value: 1}}}},
	} {
		if err := prepareRuleUpdates(&HandlerSession{}, request, nil, 0); err == nil {
			t.Fatal("nonexistent rule accepted")
		}
	}
}
