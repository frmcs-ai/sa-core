// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package amf_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/makemytechnology/mmt-studio-core/internal/crypto/mmt_crypto"
	"github.com/makemytechnology/mmt-studio-core/nf/amf"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/gmm"
	amfngap "github.com/makemytechnology/mmt-studio-core/nf/amf/internal/ngap"
	"github.com/makemytechnology/mmt-studio-core/platform/leader"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// fakeNSACF is an httptest NSACF that records every NumOfUEsUpdate
// request. In rejectAll mode it answers each operation with an
// AcuFailureItem (MAX_NBR_UE_REACHED) so the AMF must reject the
// registration with 5GMM cause #62.
type fakeNSACF struct {
	mu        sync.Mutex
	rejectAll bool
	requests  []fakeNSACFRequest
	srv       *httptest.Server
}

type fakeNSACFRequest struct {
	Supi string
	SSTs []int
	Flag string
}

func newFakeNSACF() *fakeNSACF {
	f := &fakeNSACF{}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	return f
}

func (f *fakeNSACF) handle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/nnsacf-nsac/v1/slices/ues" || r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	var req struct {
		UeACRequestInfo []struct {
			Supi             string `json:"supi"`
			AcuOperationList []struct {
				Snssai struct {
					Sst int     `json:"sst"`
					Sd  *string `json:"sd,omitempty"`
				} `json:"snssai"`
				UpdateFlag string `json:"updateFlag"`
			} `json:"acuOperationList"`
		} `json:"ueACRequestInfo"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	failures := map[string][]map[string]any{}
	f.mu.Lock()
	for _, info := range req.UeACRequestInfo {
		rec := fakeNSACFRequest{Supi: info.Supi}
		for _, op := range info.AcuOperationList {
			rec.SSTs = append(rec.SSTs, op.Snssai.Sst)
			rec.Flag = op.UpdateFlag
			if f.rejectAll && op.UpdateFlag == "INCREASE" {
				failures[info.Supi] = append(failures[info.Supi], map[string]any{
					"snssai":       map[string]any{"sst": op.Snssai.Sst},
					"failureCause": "MAX_NBR_UE_REACHED",
				})
			}
		}
		f.requests = append(f.requests, rec)
	}
	f.mu.Unlock()

	resp := map[string]any{}
	if len(failures) > 0 {
		resp["acuFailureList"] = failures
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (f *fakeNSACF) setRejectAll(v bool) {
	f.mu.Lock()
	f.rejectAll = v
	f.mu.Unlock()
}

func (f *fakeNSACF) recorded() []fakeNSACFRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]fakeNSACFRequest, len(f.requests))
	copy(out, f.requests)
	return out
}

func startAMFWithNSACF(t *testing.T, udsfURL, etcdEndpoint, ausfURL, nsacfURL, amfName string) (*amf.App, func()) {
	t.Helper()
	cfg := amf.Config{
		UDSF: state.Config{
			Endpoint:        udsfURL,
			APIVersion:      "v1",
			RequestTimeout:  5 * time.Second,
			DialTimeout:     2 * time.Second,
			IdleConnTimeout: 10 * time.Second,
		},
		Etcd: leader.Config{
			Endpoints:        []string{etcdEndpoint},
			DialTimeout:      5 * time.Second,
			SessionTTL:       5,
			OperationTimeout: 3 * time.Second,
		},
		NfInstanceId:                    uuid.New(),
		NGAPAddr:                        "127.0.0.1:0",
		NGAPTransport:                   "tcp", // Explicit in-process test transport.
		ProbeAddr:                       "127.0.0.1:0",
		MetricsAddr:                     "127.0.0.1:0",
		Identity:                        defaultIdentity(amfName),
		AUSFEndpoint:                    ausfURL,
		NSACFEndpoint:                   nsacfURL,
		ServingNetworkName:              "5G:mnc839.mcc202.3gppnetwork.org",
		ABBA:                            []byte{0x00, 0x00},
		NASIntegrityAlgorithmPreference: []uint8{gmm.AlgIDNIA2},
		NASCipheringAlgorithmPreference: []uint8{gmm.AlgIDNEA2},
		SchedulerPrefix:                 "/mmt/amf-test-" + amfName + "/timers/",
	}
	app, err := amf.New(cfg)
	if err != nil {
		t.Fatalf("amf.New: %v", err)
	}
	cctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(cctx) }()
	waitReady(t, app.ProbeAddr())
	var once sync.Once
	return app, func() { once.Do(func() { cancel(); <-done }) }
}

// driveTo5GAKASMComplete runs the shared UE-side flow: InitialUE →
// Auth Request → Auth Response → SMC → SMComplete. Returns the NAS
// PDU the AMF answered SMComplete with (Registration Accept on
// admission, Registration Reject when the NSACF refused every slice).
func driveTo5GAKASMComplete(t *testing.T, gnb amfngap.IncomingConn, ranUeID int64, k, opc []byte, supi string) (nasReply []byte, amfID int64, ueSec *gmm.SecurityContext) {
	t.Helper()
	suci := []byte{
		0x01, 0x02, 0x92, 0x38, 0x00, 0xf0, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0xf1,
	}
	initial := buildInitialUEMessagePDU(t, ranUeID, bytesToHex(suci))
	if err := gnb.Send(initial, 1); err != nil {
		t.Fatalf("initial-ue send: %v", err)
	}
	resp1, _, err := gnb.Recv()
	if err != nil {
		t.Fatalf("recv Auth Request: %v", err)
	}
	amfID, _, authReqNAS := decodeDownlinkNASTransport(t, resp1)
	if len(authReqNAS) < 3 || authReqNAS[2] != 0x56 {
		t.Fatalf("expected AuthRequest, got % x", authReqNAS[:minInt(len(authReqNAS), 6)])
	}
	rand, autn := extractRANDAUTN(t, authReqNAS[3:])
	mil := mmt_crypto.NewMilenage(nil)
	mil.SetOPc(opc)
	res, ck, ik, _, err := mil.F2345(k, rand)
	if err != nil {
		t.Fatalf("Milenage F2345: %v", err)
	}
	resStar, err := mmt_crypto.ConvA4(ck, ik, "5G:mnc839.mcc202.3gppnetwork.org", rand, res)
	if err != nil {
		t.Fatalf("ConvA4: %v", err)
	}
	if err := gnb.Send(buildUplinkNASTransportAuthResponse(t, amfID, ranUeID, resStar), 1); err != nil {
		t.Fatalf("auth-response send: %v", err)
	}
	resp2, _, err := gnb.Recv()
	if err != nil {
		t.Fatalf("recv SMC: %v", err)
	}
	_, _, smcWire := decodeDownlinkNASTransport(t, resp2)
	if len(smcWire) < 8 || smcWire[1] != 0x03 {
		t.Fatalf("expected SMC (7e 03), got % x", smcWire[:minInt(len(smcWire), 8)])
	}

	const intAlg, encAlg = 2, 2 // NIA2 / NEA2
	knasInt, knasEnc, err := gmm.DeriveNASKeys(
		deriveKAMFForUE(t, ck, ik, autn, "5G:mnc839.mcc202.3gppnetwork.org", supi), intAlg, encAlg)
	if err != nil {
		t.Fatalf("UE DeriveNASKeys: %v", err)
	}
	ueSec = &gmm.SecurityContext{
		KNASint: knasInt, KNASenc: knasEnc,
		IntAlgID: intAlg, EncAlgID: encAlg,
		ULCount: 0, DLCount: 0,
	}
	if _, err := unwrapForUE(ueSec, smcWire); err != nil {
		t.Fatalf("UE unwrap SMC: %v", err)
	}
	ueSec.DLCount = 1
	smcompleteWire, err := wrapForUE(ueSec, gmm.SHTIntegrityCipheredNewContext, []byte{0x7e, 0x00, 0x5e})
	if err != nil {
		t.Fatalf("UE wrap SMComplete: %v", err)
	}
	if err := gnb.Send(wrapUplinkNAS(t, amfID, ranUeID, smcompleteWire), 1); err != nil {
		t.Fatalf("SMComplete send: %v", err)
	}
	resp3, _, err := gnb.Recv()
	if err != nil {
		t.Fatalf("recv post-SMComplete downlink: %v", err)
	}
	_, _, _, nasReply = decodePostSMCompleteNAS(t, resp3)
	ueSec.ULCount = 1
	return nasReply, amfID, ueSec
}

// TestAMF_NSACF_AdmissionE2E proves the AMF↔NSACF wiring: the AMF
// reports a registered-UE INCREASE before Registration Accept, and a
// MAX_NBR_UE_REACHED on every candidate slice turns the registration
// into a Reject with 5GMM cause #62 "No network slices available"
// (TS 24.501 §9.11.3.2).
func TestAMF_NSACF_AdmissionE2E(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()

	dsn, downPG := startPostgres(t, ctx)
	defer downPG()
	udrApp, stopUDR := startUDRApp(t, dsn)
	defer stopUDR()
	const supi = "imsi-202839000000001"
	k, opc := seedSubscriber(t, udrApp, supi)

	vk, downVK := startValkey(t, ctx)
	defer downVK()
	udsfURL, stopUDSF := startUDSF(t, vk)
	defer stopUDSF()
	udmApp, stopUDM := startUDMApp(t, "http://"+udrApp.SBIAddr())
	defer stopUDM()
	ausfApp, stopAUSF := startAUSFApp(t, "http://"+udmApp.SBIAddr(), udsfURL)
	defer stopAUSF()
	etcdEP, downEtcd := startEtcd(t, ctx)
	defer downEtcd()

	nsacf := newFakeNSACF()
	defer nsacf.srv.Close()

	amfApp, stopAMF := startAMFWithNSACF(t, udsfURL, etcdEP,
		"http://"+ausfApp.SBIAddr(), nsacf.srv.URL, "amf-nsacf")
	defer stopAMF()

	gnb, err := amfngap.DialTCP(amfApp.NGAPAddr())
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	defer gnb.Close()
	ngSetup := buildNGSetupRequestPDU(t, "abcdef03", "stub-gnb-nsacf", "02f839", []byte{0x00, 0x00, 0x01})
	if err := gnb.Send(ngSetup, 0); err != nil {
		t.Fatalf("ng-setup send: %v", err)
	}
	if _, _, err := gnb.Recv(); err != nil {
		t.Fatalf("ng-setup recv: %v", err)
	}

	// UE #1 — NSACF admits. The AMF must have posted an INCREASE for
	// the UE's SUPI before answering with Registration Accept (SHT=2).
	reply, _, _ := driveTo5GAKASMComplete(t, gnb, 0x7001, k, opc, supi)
	if len(reply) < 3 || reply[1] != 0x02 {
		t.Fatalf("UE#1: expected secured Registration Accept (7e 02), got % x", reply[:minInt(len(reply), 8)])
	}
	reqs := nsacf.recorded()
	if len(reqs) != 1 {
		t.Fatalf("NSACF saw %d requests, want 1", len(reqs))
	}
	if reqs[0].Supi != supi || reqs[0].Flag != "INCREASE" || len(reqs[0].SSTs) == 0 {
		t.Fatalf("NSACF request = %+v, want INCREASE for %s", reqs[0], supi)
	}

	// UE #2 — NSACF rejects every slice. The AMF must answer
	// SMComplete with a plain Registration Reject carrying cause #62.
	nsacf.setRejectAll(true)
	reply, _, _ = driveTo5GAKASMComplete(t, gnb, 0x7002, k, opc, supi)
	if len(reply) < 4 || reply[1] != 0x00 || reply[2] != 0x44 {
		t.Fatalf("UE#2: expected plain Registration Reject (7e 00 44), got % x", reply[:minInt(len(reply), 8)])
	}
	if reply[3] != gmm.RejectCauseNoNetworkSlices {
		t.Fatalf("UE#2: reject cause=%d, want %d (no network slices available)", reply[3], gmm.RejectCauseNoNetworkSlices)
	}
}
