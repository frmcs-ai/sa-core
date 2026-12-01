// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
package pfcp

import (
	"bytes"
	"net"
	"testing"

	"github.com/makemytechnology/pfcpgen/pkg/runtime"
)

// Exercises one representative message from every PFCP procedure family.
// After the decomposition pass, scalar IEs expose typed fields (uint8/16/32,
// bit-flags) rather than raw Value []byte.
func TestAllProcedures(t *testing.T) {
	cases := []struct {
		name string
		msg  interface {
			Encode() ([]byte, error)
		}
		wantType byte
	}{
		{
			name: "HeartbeatRequest",
			msg: &HeartbeatRequest{
				SequenceNumber:    1,
				RecoveryTimeStamp: RecoveryTimeStamp{Value: 0xE13CE580},
			},
			wantType: 1,
		},
		{
			name: "HeartbeatResponse",
			msg: &HeartbeatResponse{
				SequenceNumber:    1,
				RecoveryTimeStamp: RecoveryTimeStamp{Value: 0xE13CE580},
			},
			wantType: 2,
		},
		{
			name: "AssociationSetupRequest",
			msg: &AssociationSetupRequest{
				SequenceNumber:    42,
				NodeID:            runtime.NodeID{Type: 0, IPv4: net.ParseIP("10.1.2.3")},
				RecoveryTimeStamp: RecoveryTimeStamp{Value: 0xE13CE580},
			},
			wantType: 5,
		},
		{
			name: "AssociationSetupResponse",
			msg: &AssociationSetupResponse{
				SequenceNumber:    42,
				NodeID:            runtime.NodeID{Type: 2, FQDN: "upf.5gc.local"},
				Cause:             Cause{Value: CauseRequestAccepted}, // generated constant
				RecoveryTimeStamp: RecoveryTimeStamp{Value: 0xE13CE580},
			},
			wantType: 6,
		},
		{
			name: "AssociationReleaseRequest",
			msg: &AssociationReleaseRequest{
				SequenceNumber: 7,
				NodeID:         runtime.NodeID{Type: 0, IPv4: net.ParseIP("10.1.2.3")},
			},
			wantType: 9,
		},
		{
			name: "AssociationReleaseResponse",
			msg: &AssociationReleaseResponse{
				SequenceNumber: 7,
				NodeID:         runtime.NodeID{Type: 0, IPv4: net.ParseIP("10.1.2.3")},
				Cause:          Cause{Value: CauseRequestAccepted},
			},
			wantType: 10,
		},
		{
			name: "SessionEstablishmentRequest",
			msg: &SessionEstablishmentRequest{
				SEID:           0x1122334455667788,
				SequenceNumber: 100,
				NodeID:         runtime.NodeID{Type: 0, IPv4: net.ParseIP("10.1.2.3")},
				CPFSEID:        runtime.FSEID{SEID: 0xAABBCCDDEEFF0011, IPv4: net.ParseIP("10.0.0.1")},
				CreatePDR: []CreatePDR{
					{
						PDRID:      PacketDetectionRuleID{Value: 1},
						Precedence: Precedence{Value: 10},
						PDI: PDI{
							SourceInterface: SourceInterface{Value: SourceInterfaceAccess},
						},
					},
				},
				CreateFAR: []CreateFAR{
					{
						FARID:       FARID{Value: 1},
						ApplyAction: ApplyAction{FORW: 1}, // forward
					},
				},
			},
			wantType: 50,
		},
		{
			name: "SessionEstablishmentResponse",
			msg: &SessionEstablishmentResponse{
				SEID:           0x1122334455667788,
				SequenceNumber: 100,
				NodeID:         runtime.NodeID{Type: 0, IPv4: net.ParseIP("10.1.2.3")},
				Cause:          Cause{Value: CauseRequestAccepted},
				UPFSEID:        &runtime.FSEID{SEID: 123, IPv4: net.ParseIP("10.1.2.3")},
			},
			wantType: 51,
		},
		{
			name: "SessionModificationRequest",
			msg: &SessionModificationRequest{
				SEID:           0x1122334455667788,
				SequenceNumber: 101,
				UpdateFAR: []UpdateFAR{
					{
						FARID:       FARID{Value: 1},
						ApplyAction: &ApplyAction{DROP: 1},
					},
				},
			},
			wantType: 52,
		},
		{
			name: "SessionModificationResponse",
			msg: &SessionModificationResponse{
				SEID:           0x1122334455667788,
				SequenceNumber: 101,
				Cause:          Cause{Value: CauseRequestAccepted},
			},
			wantType: 53,
		},
		{
			name: "SessionDeletionRequest",
			msg: &SessionDeletionRequest{
				SEID:           0x1122334455667788,
				SequenceNumber: 102,
			},
			wantType: 54,
		},
		{
			name: "SessionDeletionResponse",
			msg: &SessionDeletionResponse{
				SEID:           0x1122334455667788,
				SequenceNumber: 102,
				Cause:          Cause{Value: CauseRequestAccepted},
			},
			wantType: 55,
		},
		{
			name: "SessionReportRequest",
			msg: &SessionReportRequest{
				SEID:           0x1122334455667788,
				SequenceNumber: 200,
				ReportType:     ReportType{DLDR: 1}, // downlink data report
			},
			wantType: 56,
		},
		{
			name: "SessionReportResponse",
			msg: &SessionReportResponse{
				SEID:           0x1122334455667788,
				SequenceNumber: 200,
				Cause:          Cause{Value: CauseRequestAccepted},
			},
			wantType: 57,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wire, err := tc.msg.Encode()
			if err != nil {
				t.Fatalf("Encode: %v", err)
			}
			if wire[1] != tc.wantType {
				t.Errorf("MsgType: got %d want %d", wire[1], tc.wantType)
			}

			obj, err := DecodePFCPMessage(wire)
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			enc2, ok := obj.(interface {
				Encode() ([]byte, error)
			})
			if !ok {
				t.Fatalf("decoded type %T lacks Encode", obj)
			}
			wire2, err := enc2.Encode()
			if err != nil {
				t.Fatalf("re-Encode: %v", err)
			}
			if !bytes.Equal(wire, wire2) {
				t.Errorf("round-trip mismatch\n  first:  %x\n  second: %x", wire, wire2)
			}
		})
	}
}

// Verify grouped IE recursion with newly decomposed scalar IEs.
func TestGroupedIENesting(t *testing.T) {
	src := &SessionEstablishmentRequest{
		SEID:           0xDEADBEEF,
		SequenceNumber: 1,
		NodeID:         runtime.NodeID{Type: 0, IPv4: net.ParseIP("1.2.3.4")},
		CPFSEID:        runtime.FSEID{SEID: 0xAA, IPv4: net.ParseIP("5.6.7.8")},
		CreatePDR: []CreatePDR{
			{
				PDRID:      PacketDetectionRuleID{Value: 1},
				Precedence: Precedence{Value: 5},
				PDI: PDI{
					SourceInterface: SourceInterface{Value: SourceInterfaceAccess},
					FTEID: &runtime.FTEID{
						TEID: 0xCAFED00D,
						IPv4: net.ParseIP("192.168.1.1"),
					},
					QFI: []QFI{{Value: 9}},
				},
			},
		},
		CreateFAR: []CreateFAR{
			{
				FARID:       FARID{Value: 1},
				ApplyAction: ApplyAction{FORW: 1},
				ForwardingParameters: &ForwardingParameters{
					DestinationInterface: DestinationInterface{Value: DestinationInterfaceCore},
					// 0x0001 = GTP-U/UDP/IPv4 → TEID + IPv4 follow.
					OuterHeaderCreation: &OuterHeaderCreation{
						Description: runtime.OHCDescGTPUUDPIPv4,
						TEID:        0x11223344,
						IPv4:        net.IPv4(0x0A, 0x0B, 0x0C, 0x0D).To4(),
					},
				},
			},
		},
	}
	wire, err := src.Encode()
	if err != nil {
		t.Fatal(err)
	}
	obj, err := DecodePFCPMessage(wire)
	if err != nil {
		t.Fatal(err)
	}
	got := obj.(*SessionEstablishmentRequest)
	if len(got.CreatePDR) != 1 {
		t.Fatalf("CreatePDR count: %d", len(got.CreatePDR))
	}
	pdr := got.CreatePDR[0]
	if pdr.PDI.FTEID == nil || pdr.PDI.FTEID.TEID != 0xCAFED00D {
		t.Errorf("nested F-TEID not decoded: %+v", pdr.PDI.FTEID)
	}
	if pdr.PDRID.Value != 1 {
		t.Errorf("PDRID: got %d want 1", pdr.PDRID.Value)
	}
	if pdr.Precedence.Value != 5 {
		t.Errorf("Precedence: got %d want 5", pdr.Precedence.Value)
	}
	if len(got.CreateFAR) != 1 {
		t.Fatalf("CreateFAR count: %d", len(got.CreateFAR))
	}
	far := got.CreateFAR[0]
	if far.ApplyAction.FORW != 1 {
		t.Errorf("FAR ApplyAction.FORW: got %d want 1", far.ApplyAction.FORW)
	}
	if far.ForwardingParameters == nil || far.ForwardingParameters.OuterHeaderCreation == nil {
		t.Errorf("FAR nested params not decoded: %+v", far)
	}
	if far.ForwardingParameters.DestinationInterface.Value != DestinationInterfaceCore {
		t.Errorf("DestinationInterface: got %d want %d",
			far.ForwardingParameters.DestinationInterface.Value, DestinationInterfaceCore)
	}
}

// Malformed input must not panic.
func TestDecodeNoPanic(t *testing.T) {
	for i := 0; i < 20; i++ {
		data := bytes.Repeat([]byte{0x21, 0x32, 0x00, 0x10, 0xAA}, 1)[:min(i, 5)]
		_, _ = DecodePFCPMessage(data)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
