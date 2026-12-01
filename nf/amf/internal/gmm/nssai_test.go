// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// nssai_test.go — wire pins for the NAS NSSAI IE value decoder
// (TS 24.501 §9.11.3.37 / §9.11.2.8) and the requested-NSSAI feed
// into slice selection (NSSF) and admission (NSACF) inputs.
package gmm

import (
	"context"
	"reflect"
	"testing"

	"github.com/google/uuid"
	gennas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/subscription"
)

// TestParseNSSAIValue_WirePins — the §9.11.2.8 content-length
// alternatives, byte-exact.
func TestParseNSSAIValue_WirePins(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
		want []NssfSnssai
	}{
		{
			name: "SST only",
			in:   []byte{0x01, 0x01},
			want: []NssfSnssai{{SST: 1}},
		},
		{
			name: "SST + SD",
			in:   []byte{0x04, 0x02, 0x0a, 0x0b, 0x0c},
			want: []NssfSnssai{{SST: 2, SD: "0a0b0c"}},
		},
		{
			name: "SST + mapped HPLMN SST (mapped half dropped)",
			in:   []byte{0x02, 0x03, 0x01},
			want: []NssfSnssai{{SST: 3}},
		},
		{
			name: "SST + SD + mapped SST + mapped SD",
			in:   []byte{0x08, 0x02, 0x0a, 0x0b, 0x0c, 0x01, 0x0d, 0x0e, 0x0f},
			want: []NssfSnssai{{SST: 2, SD: "0a0b0c"}},
		},
		{
			name: "two values",
			in:   []byte{0x01, 0x01, 0x04, 0x02, 0xaa, 0xbb, 0xcc},
			want: []NssfSnssai{{SST: 1}, {SST: 2, SD: "aabbcc"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseNSSAIValue(tc.in)
			if err != nil {
				t.Fatalf("ParseNSSAIValue(% x): %v", tc.in, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

// TestParseNSSAIValue_Malformed — reserved lengths and overruns error
// (the caller then treats the IE as absent, TS 24.501 §5.5.1.2.2).
func TestParseNSSAIValue_Malformed(t *testing.T) {
	for _, in := range [][]byte{
		{},                 // empty value part
		{0x03, 0x01, 0x02}, // reserved contents length 3
		{0x04, 0x01},       // length overruns the IE
		{0x00},             // zero-length S-NSSAI
	} {
		if _, err := ParseNSSAIValue(in); err == nil {
			t.Errorf("ParseNSSAIValue(% x) accepted malformed input", in)
		}
	}
}

// TestParseNSSAIValue_CapsAtEight — "the total number of S-NSSAI
// values in a requested NSSAI shall not exceed eight" (§9.11.3.37
// NOTE 1): the decoder stops at eight.
func TestParseNSSAIValue_CapsAtEight(t *testing.T) {
	var in []byte
	for i := 1; i <= 10; i++ {
		in = append(in, 0x01, byte(i))
	}
	got, err := ParseNSSAIValue(in)
	if err != nil {
		t.Fatalf("ParseNSSAIValue: %v", err)
	}
	if len(got) != 8 {
		t.Fatalf("len=%d, want 8", len(got))
	}
}

func TestEncodeNSSAIValue_WirePins(t *testing.T) {
	got, err := EncodeNSSAIValue([]NssfSnssai{
		{SST: 1},
		{SST: 2, SD: "0a0b0c"},
	})
	if err != nil {
		t.Fatalf("EncodeNSSAIValue: %v", err)
	}
	want := []byte{0x01, 0x01, 0x04, 0x02, 0x0a, 0x0b, 0x0c}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got % x, want % x", got, want)
	}
}

func TestBuildRegistrationAccept_IncludesAllowedNSSAI(t *testing.T) {
	wire, err := buildRegistrationAccept(
		[]byte{0x11, 0x22, 0x33, 0x44},
		[]byte{0x00, 0xf1, 0x10},
		0x01,
		1,
		0,
		[]NssfSnssai{{SST: 1, SD: "010203"}},
	)
	if err != nil {
		t.Fatalf("buildRegistrationAccept: %v", err)
	}
	decoded, err := gennas.DecodeNASMessage(wire)
	if err != nil {
		t.Fatalf("DecodeNASMessage: %v (wire=% x)", err, wire)
	}
	accept, ok := decoded.(*gennas.RegistrationAccept)
	if !ok {
		t.Fatalf("decoded type %T, want *nas.RegistrationAccept", decoded)
	}
	if accept.AllowedNSSAI == nil {
		t.Fatal("Registration Accept omitted Allowed NSSAI")
	}
	if want := []byte{0x04, 0x01, 0x01, 0x02, 0x03}; !reflect.DeepEqual(accept.AllowedNSSAI.Value, want) {
		t.Fatalf("Allowed NSSAI = % x, want % x", accept.AllowedNSSAI.Value, want)
	}
}

// recordingNssf captures the SliceInfo the dispatcher submits.
type recordingNssf struct {
	got  NssfSliceInfo
	tai  NssfTai
	nfID uuid.UUID
}

func (r *recordingNssf) Select(_ context.Context, _ string, nfID uuid.UUID, tai NssfTai, info NssfSliceInfo) (*NssfAuthorizedSliceInfo, error) {
	r.got = info
	r.tai = tai
	r.nfID = nfID
	allowed := info.SubscribedNssai[0].SubscribedSnssai
	return &NssfAuthorizedSliceInfo{AllowedNssaiList: []NssfAllowedNssai{{
		AccessType:        "3GPP_ACCESS",
		AllowedSnssaiList: []NssfAllowedSnssai{{AllowedSnssai: allowed}},
	}}}, nil
}

// TestQueryNssf_UsesRequestedAndSubscribedNssai pins all three data owners:
// Requested NSSAI from NAS, subscribed/default NSSAI from Nudm_SDM, and TAI
// from the NGAP user location stored on the UE context.
func TestQueryNssf_UsesRequestedAndSubscribedNssai(t *testing.T) {
	nssf := &recordingNssf{}
	amfID := uuid.MustParse("6c455a20-0000-4000-8000-000000000001")
	d := &Dispatcher{cfg: Config{Nssf: nssf, NFInstanceID: amfID}}
	amData := subscription.AccessAndMobilityData{
		DefaultSNSSAIs: []subscription.SNSSAI{{SST: 1, SD: "010203"}},
		SingleSNSSAIs: []subscription.SNSSAI{
			{SST: 1, SD: "010203"},
			{SST: 2, SD: "0a0b0c"},
			{SST: 3},
		},
	}

	u := registeredUE()
	u.TAIPLMN = []byte{0x02, 0x92, 0x38}
	u.TAC = []byte{0x00, 0x00, 0x17}
	u.RequestedNssai = []NssfSnssai{{SST: 2, SD: "0a0b0c"}, {SST: 3}}
	if _, err := d.queryNssfForUE(context.Background(), u, amData); err != nil {
		t.Fatalf("queryNssfForUE: %v", err)
	}
	if !reflect.DeepEqual(nssf.got.RequestedNssai, u.RequestedNssai) {
		t.Fatalf("NSSF requestedNssai = %+v, want %+v", nssf.got.RequestedNssai, u.RequestedNssai)
	}
	wantSubscribed := []NssfSubscribedSnssai{
		{SubscribedSnssai: NssfSnssai{SST: 1, SD: "010203"}, DefaultIndication: true},
		{SubscribedSnssai: NssfSnssai{SST: 2, SD: "0a0b0c"}},
		{SubscribedSnssai: NssfSnssai{SST: 3}},
	}
	if !reflect.DeepEqual(nssf.got.SubscribedNssai, wantSubscribed) {
		t.Fatalf("NSSF subscribedNssai = %+v, want %+v", nssf.got.SubscribedNssai, wantSubscribed)
	}
	if nssf.tai.PlmnId.Mcc != "202" || nssf.tai.PlmnId.Mnc != "839" || nssf.tai.Tac != "000017" {
		t.Fatalf("NSSF TAI = %+v, want PLMN 202/839 TAC 000017", nssf.tai)
	}
	if nssf.nfID != amfID {
		t.Fatalf("NSSF nf-id = %s, want configured AMF %s", nssf.nfID, amfID)
	}

	// When Requested NSSAI is absent, the request uses only the
	// subscriber's tester-provisioned default S-NSSAI.
	u2 := registeredUE()
	u2.TAIPLMN = append([]byte(nil), u.TAIPLMN...)
	u2.TAC = append([]byte(nil), u.TAC...)
	if _, err := d.queryNssfForUE(context.Background(), u2, amData); err != nil {
		t.Fatalf("queryNssfForUE (default): %v", err)
	}
	if !reflect.DeepEqual(nssf.got.RequestedNssai, []NssfSnssai{{SST: 1, SD: "010203"}}) {
		t.Fatalf("default requestedNssai = %+v, want tester-provisioned default", nssf.got.RequestedNssai)
	}
}

// TestCandidateSnssais_RequiresNSSFResult ensures neither Requested NSSAI nor
// an in-process slice is used as authorization data.
func TestCandidateSnssais_RequiresNSSFResult(t *testing.T) {
	u := registeredUE()
	u.AllowedNssaiJSON = ""
	if got := candidateSnssais(u); len(got) != 0 {
		t.Fatalf("no NSSF result produced candidates: %+v", got)
	}
	u.RequestedNssai = []NssfSnssai{{SST: 2, SD: "0a0b0c"}}
	if got := candidateSnssais(u); len(got) != 0 {
		t.Fatalf("Requested NSSAI was treated as authorization: %+v", got)
	}
	u.AllowedNssaiJSON = `{"allowedNssaiList":[{"accessType":"3GPP_ACCESS","allowedSnssaiList":[{"allowedSnssai":{"sst":7}}]}]}`
	if got := candidateSnssais(u); !reflect.DeepEqual(got, []NssfSnssai{{SST: 7}}) {
		t.Fatalf("authorized candidates: %+v", got)
	}
}
