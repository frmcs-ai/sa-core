// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package smf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	asnrt "github.com/makemytechnology/asn1go/pkg/runtime"
	nas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
	ngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	pfcp "github.com/makemytechnology/mmt-studio-core/codecs/gen/pfcp"
	namf "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/namf_communication"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nsmf_pdusession"
	"github.com/makemytechnology/mmt-studio-core/infra/sbi"
	"github.com/makemytechnology/mmt-studio-core/nf/pcf"
	"github.com/makemytechnology/mmt-studio-core/nf/smf"
	"github.com/makemytechnology/mmt-studio-core/nf/udsf"
	"github.com/makemytechnology/mmt-studio-core/platform/db"
	"github.com/makemytechnology/mmt-studio-core/platform/sbihttp"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
	pfcprt "github.com/makemytechnology/pfcpgen/pkg/runtime"
)

// --- containers -------------------------------------------------------------

func startPostgres(t *testing.T, ctx context.Context) (string, func()) {
	t.Helper()
	c, err := tcpostgres.Run(ctx,
		"postgres:16-alpine",
		tcpostgres.WithDatabase("mmt_smf_test"),
		tcpostgres.WithUsername("mmt"),
		tcpostgres.WithPassword("mmt-password"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(60*time.Second),
		),
	)
	if err != nil {
		t.Skipf("skip: cannot start postgres: %v", err)
	}
	dsn, err := c.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		_ = testcontainers.TerminateContainer(c)
		t.Fatalf("dsn: %v", err)
	}
	return dsn, func() { _ = testcontainers.TerminateContainer(c) }
}

func startValkey(t *testing.T, ctx context.Context) (string, func()) {
	t.Helper()
	req := testcontainers.ContainerRequest{
		Image:        "valkey/valkey:7-alpine",
		ExposedPorts: []string{"6379/tcp"},
		WaitingFor:   wait.ForLog("Ready to accept connections").WithStartupTimeout(60 * time.Second),
	}
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: req,
		Started:          true,
	})
	if err != nil {
		t.Skipf("skip: cannot start valkey: %v", err)
	}
	host, _ := c.Host(ctx)
	port, _ := c.MappedPort(ctx, "6379")
	return host + ":" + port.Port(), func() { _ = testcontainers.TerminateContainer(c) }
}

func waitReady(t *testing.T, probeAddr string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + probeAddr + "/readyz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("probe never became ready")
}

// --- fake UPF (N4 PFCP responder) -------------------------------------------

type fakeUPF struct {
	conn *net.UDPConn
	mu   sync.Mutex
	// activations records (teid, ipv4) from Session Modification
	// UpdateFAR OuterHeaderCreation.
	activations []pfcp.OuterHeaderCreation
	deletions   int
	// qers records the §7.5.2.5 Create QER IEs carried in Session
	// Establishment (the Session-AMBR leg + per-flow QERs).
	qers []pfcp.CreateQER
	// pdrs records the §7.5.2.2 Create PDR IEs carried in Session
	// Establishment (default pair + dedicated-QoS-flow pairs).
	pdrs []pfcp.CreatePDR
	// deactivations records the Apply Actions of tunnel-less Update
	// FARs — the AN-release BUFF+NOCP leg (TS 29.244 §8.2.26).
	deactivations []pfcp.ApplyAction
	// modPDRs / removedPDRs record the §7.5.4.2 Create PDR IEs and the
	// §7.5.4.6 Remove PDR IEs carried in Session Modification — the
	// dedicated-QoS-flow install / rollback legs.
	modPDRs     []pfcp.CreatePDR
	removedPDRs []pfcp.RemovePDR
	// modFARs / removedFARs record the §7.5.4.2 Create FAR IEs and
	// §7.5.4.7 Remove FAR IEs in Session Modification — the ULCL
	// breakout / removal legs.
	modFARs     []pfcp.CreateFAR
	removedFARs []pfcp.RemoveFAR
	// modTEIDs counts CH=1 Create PDRs answered inside modifications
	// (§7.5.5 Created PDR — the ULCL N9 allocation); allocated TEIDs
	// are 0xC000+n.
	modTEIDs uint32
	// cpAddr / cpSeid identify the CP peer for UPF-initiated §7.5.8
	// Session Report Requests: the SMF's N4 source address and the
	// CP F-SEID it signalled at establishment.
	cpAddr *net.UDPAddr
	cpSeid uint64
	// reportResps receives the §7.5.9 Session Report Responses the CP
	// answers with.
	reportResps chan *pfcp.SessionReportResponse
}

func startFakeUPF(t *testing.T) (*fakeUPF, string) {
	t.Helper()
	addr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("upf: resolve: %v", err)
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		t.Fatalf("upf: listen: %v", err)
	}
	u := &fakeUPF{conn: conn, reportResps: make(chan *pfcp.SessionReportResponse, 4)}
	go u.serve(t)
	t.Cleanup(func() { _ = conn.Close() })
	return u, conn.LocalAddr().String()
}

func (u *fakeUPF) serve(t *testing.T) {
	nodeID := pfcprt.NodeID{Type: 0, IPv4: net.ParseIP("127.0.0.1")}
	rts := pfcp.RecoveryTimeStamp{Value: 1}
	buf := make([]byte, 65536)
	for {
		n, raddr, err := u.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		msg, err := pfcp.DecodePFCPMessage(buf[:n])
		if err != nil {
			continue
		}
		var out []byte
		switch m := msg.(type) {
		case *pfcp.AssociationSetupRequest:
			resp := &pfcp.AssociationSetupResponse{
				SequenceNumber:    m.SequenceNumber,
				NodeID:            nodeID,
				Cause:             pfcp.Cause{Value: pfcp.CauseRequestAccepted},
				RecoveryTimeStamp: rts,
			}
			out, _ = resp.Encode()
		case *pfcp.HeartbeatRequest:
			resp := &pfcp.HeartbeatResponse{
				SequenceNumber:    m.SequenceNumber,
				RecoveryTimeStamp: rts,
			}
			out, _ = resp.Encode()
		case *pfcp.SessionEstablishmentRequest:
			u.mu.Lock()
			u.qers = append(u.qers, m.CreateQER...)
			u.pdrs = append(u.pdrs, m.CreatePDR...)
			u.cpAddr, u.cpSeid = raddr, m.CPFSEID.SEID
			u.mu.Unlock()
			resp := &pfcp.SessionEstablishmentResponse{
				SEID:           m.CPFSEID.SEID,
				SequenceNumber: m.SequenceNumber,
				NodeID:         nodeID,
				Cause:          pfcp.Cause{Value: pfcp.CauseRequestAccepted},
				UPFSEID:        &pfcprt.FSEID{SEID: m.CPFSEID.SEID ^ 0xABCD, IPv4: net.ParseIP("127.0.0.1")},
				CreatedPDR: []pfcp.CreatedPDR{{
					PDRID: pfcp.PacketDetectionRuleID{Value: 1},
					FTEID: &pfcprt.FTEID{TEID: 0x00001234, IPv4: net.ParseIP("127.0.0.1")},
				}},
			}
			out, _ = resp.Encode()
		case *pfcp.SessionModificationRequest:
			u.mu.Lock()
			u.modPDRs = append(u.modPDRs, m.CreatePDR...)
			u.removedPDRs = append(u.removedPDRs, m.RemovePDR...)
			u.modFARs = append(u.modFARs, m.CreateFAR...)
			u.removedFARs = append(u.removedFARs, m.RemoveFAR...)
			for _, far := range m.UpdateFAR {
				if far.UpdateForwardingParameters != nil && far.UpdateForwardingParameters.OuterHeaderCreation != nil {
					u.activations = append(u.activations, *far.UpdateForwardingParameters.OuterHeaderCreation)
				}
				if far.UpdateForwardingParameters == nil && far.ApplyAction != nil {
					u.deactivations = append(u.deactivations, *far.ApplyAction)
				}
			}
			resp := &pfcp.SessionModificationResponse{
				SEID:           m.SEID,
				SequenceNumber: m.SequenceNumber,
				Cause:          pfcp.Cause{Value: pfcp.CauseRequestAccepted},
			}
			// §7.5.5 Created PDR — CH=1 Create PDRs inside a
			// modification get UP-allocated F-TEIDs (0xC000+n),
			// mirroring the real handler (the ULCL N9 leg).
			for i := range m.CreatePDR {
				if m.CreatePDR[i].PDI.FTEID != nil && m.CreatePDR[i].PDI.FTEID.CH {
					u.modTEIDs++
					resp.CreatedPDR = append(resp.CreatedPDR, pfcp.CreatedPDR{
						PDRID: m.CreatePDR[i].PDRID,
						FTEID: &pfcprt.FTEID{TEID: 0xC000 + u.modTEIDs, IPv4: net.ParseIP("127.0.0.1")},
					})
				}
			}
			u.mu.Unlock()
			out, _ = resp.Encode()
		case *pfcp.SessionReportResponse:
			select {
			case u.reportResps <- m:
			default:
			}
			continue
		case *pfcp.SessionDeletionRequest:
			u.mu.Lock()
			u.deletions++
			u.mu.Unlock()
			resp := &pfcp.SessionDeletionResponse{
				SEID:           m.SEID,
				SequenceNumber: m.SequenceNumber,
				Cause:          pfcp.Cause{Value: pfcp.CauseRequestAccepted},
			}
			out, _ = resp.Encode()
		default:
			continue
		}
		_, _ = u.conn.WriteToUDP(out, raddr)
	}
}

// sendDLDR originates a UPF-initiated §7.5.8 Session Report Request
// (Downlink Data Report, TS 29.244 §7.5.8.2) toward the SMF's N4
// endpoint, addressed by the CP F-SEID learned at establishment.
func (u *fakeUPF) sendDLDR(t *testing.T, seq uint32) {
	t.Helper()
	u.mu.Lock()
	cp, seid := u.cpAddr, u.cpSeid
	u.mu.Unlock()
	if cp == nil {
		t.Fatal("fake UPF has not seen an establishment yet")
	}
	req := &pfcp.SessionReportRequest{
		SEID:           seid,
		SequenceNumber: seq,
		ReportType:     pfcp.ReportType{DLDR: 1},
		DownlinkDataReport: &pfcp.DownlinkDataReport{
			PDRID: []pfcp.PacketDetectionRuleID{{Value: 2}},
		},
	}
	raw, err := req.Encode()
	if err != nil {
		t.Fatalf("encode DLDR: %v", err)
	}
	if _, err := u.conn.WriteToUDP(raw, cp); err != nil {
		t.Fatalf("send DLDR: %v", err)
	}
}

// --- fake AMF (Namf_Communication receiver) ---------------------------------

type n1n2Capture struct {
	ReqData namf.N1N2MessageTransferReqData
	N1      []byte
	N2      []byte
}

func startFakeAMF(t *testing.T) (*httptest.Server, chan n1n2Capture) {
	t.Helper()
	ch := make(chan n1n2Capture, 4)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /namf-comm/v1/ue-contexts/{ueContextId}/n1-n2-messages", func(w http.ResponseWriter, r *http.Request) {
		rel, err := sbi.ParseRelated(r.Header.Get("Content-Type"), r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var reqData namf.N1N2MessageTransferReqData
		if err := json.Unmarshal(rel.JSON, &reqData); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		cap := n1n2Capture{ReqData: reqData}
		if reqData.N1MessageContainer != nil {
			cap.N1 = rel.Binary[reqData.N1MessageContainer.N1MessageContent.ContentId]
		}
		if reqData.N2InfoContainer != nil && reqData.N2InfoContainer.SmInfo != nil && reqData.N2InfoContainer.SmInfo.N2InfoContent != nil {
			cap.N2 = rel.Binary[reqData.N2InfoContainer.SmInfo.N2InfoContent.NgapData.ContentId]
		}
		ch <- cap
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(namf.N1N2MessageTransferRspData{
			Cause: namf.N1N2TRANSFERINITIATED,
		})
	})
	// TS 29.500 V19.6.0 §5.2.1: HTTP/2 shall be used on the SBI.
	// The production Namf client uses prior-knowledge h2c with no
	// HTTP/1.1 fallback, so its test peer must model a conformant AMF.
	srv := httptest.NewServer(sbihttp.H2C(mux))
	t.Cleanup(srv.Close)
	return srv, ch
}

// --- helpers ------------------------------------------------------------------

func writePolicy(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sm-policy.yaml")
	// One static PCC rule (TS 29.512 §5.6.2.6) rides the default
	// session rule so the establishment decision already carries
	// pccRules/qosDecs — the E2E asserts the SMF binds it to a
	// dedicated QoS flow (QFI 2) and the UPF sees the per-flow
	// PDR pair + QER.
	body := `
default:
  sessAmbr: { uplink: "200 Mbps", downlink: "1 Gbps" }
  qos: { fiveQi: 9, arpLevel: 6 }
  offline: true
  pccRules:
    - ruleId: "gaming-priority"
      precedence: 50
      flowDescs: ["permit out 17 from 10.60.0.5 to any 7777"]
      fiveQi: 7
      maxbrUl: "5 Mbps"
      maxbrDl: "5 Mbps"
`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	return path
}

// testCHFEndpoint, when non-empty, wires the SMF's optional
// Nchf_ConvergedCharging integration to that CHF base URL. Default ""
// keeps charging disabled (so the build-tagged UPF e2e test is
// unaffected).
var testCHFEndpoint string

// chfCounters records the charging calls a fake CHF received.
type chfCounters struct{ creates, releases atomic.Int32 }

// startFakeCHF stands up a minimal Nchf_ConvergedCharging endpoint that
// records Create/Release calls, so the SMF's charging integration is
// observable.
func startFakeCHF(t *testing.T) (*httptest.Server, *chfCounters) {
	t.Helper()
	ctr := &chfCounters{}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /nchf-convergedcharging/v3/chargingdata", func(w http.ResponseWriter, r *http.Request) {
		ctr.creates.Add(1)
		w.Header().Set("Location", "http://chf.test/nchf-convergedcharging/v3/chargingdata/ref-1")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"invocationSequenceNumber":1,"invocationTimeStamp":"2026-01-01T00:00:00Z"}`))
	})
	mux.HandleFunc("POST /nchf-convergedcharging/v3/chargingdata/{ref}/release", func(w http.ResponseWriter, r *http.Request) {
		ctr.releases.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	// TS 29.500 V19.6.0 §5.2.1 also applies to Nchf. Keep this fake
	// on the same mandatory HTTP/2 transport as the production CHF.
	srv := httptest.NewServer(sbihttp.H2C(mux))
	t.Cleanup(srv.Close)
	return srv, ctr
}

func startSMF(t *testing.T, dsn, udsfEP, pcfEP, amfEP, upfAddr string) (*smf.App, func()) {
	return startSMFCfg(t, dsn, udsfEP, pcfEP, amfEP, upfAddr, false)
}

// startSMFCfg starts an SMF, optionally with the SMF→PCF PCC-rule
// outcome report enabled (Config.ReportPccRuleOutcome — the reverse
// AF-notification leg).
func startSMFCfg(t *testing.T, dsn, udsfEP, pcfEP, amfEP, upfAddr string, reportOutcome bool) (*smf.App, func()) {
	t.Helper()
	t.Setenv(db.MigrateDSNEnv, dsn)
	app, err := smf.New(smf.Config{
		DefaultQFI:           1,
		DB:                   db.Config{DSN: dsn, MaxConns: 4, MinConns: 1, ConnectTimeout: 5 * time.Second, HealthCheckPeriod: 5 * time.Second},
		UDSF:                 state.Config{Endpoint: udsfEP, APIVersion: "v1", RequestTimeout: 5 * time.Second, DialTimeout: 2 * time.Second, IdleConnTimeout: 10 * time.Second},
		UECIDR:               "10.45.0.0/24",
		UPFN4Addr:            upfAddr,
		N4NodeID:             "127.0.0.1",
		PCFEndpoint:          pcfEP,
		CHFEndpoint:          testCHFEndpoint,
		AMFCommEndpoint:      amfEP,
		SBIAddr:              "127.0.0.1:0",
		ProbeAddr:            "127.0.0.1:0",
		MetricsAddr:          "127.0.0.1:0",
		NotificationBase:     "http://127.0.0.1:0",
		ReportPccRuleOutcome: reportOutcome,
	})
	if err != nil {
		t.Fatalf("smf.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	waitReady(t, app.ProbeAddr())
	return app, func() { cancel(); <-done }
}

// buildEstablishmentRequest renders the UE's PDU SESSION
// ESTABLISHMENT REQUEST (TS 24.501 §8.3.1).
func buildEstablishmentRequest(t *testing.T, psi, pti uint8) []byte {
	t.Helper()
	req := &nas.PDUSessionEstablishmentRequest{
		PDUSessionID: psi,
		PTI:          pti,
		IntegrityProtectionMaximumDataRate: nas.MaxDataRatePerUEForUserPlaneIntegrity{
			MaxUL: 0xFF, MaxDL: 0xFF, // full rate
		},
		PDUSessionType: &nas.PDUSessionType{Value: 1}, // IPv4
	}
	raw, err := req.Encode()
	if err != nil {
		t.Fatalf("encode establishment request: %v", err)
	}
	return raw
}

// TestSMF_PDUSession_Establish_Activate_Failover_Release drives the
// full TS 23.502 §4.3.2.2.1 establishment flow against a real PCF /
// UDSF / Postgres and emulated UPF + AMF:
//
//  1. Create SM Context (multipart, N1 establishment request) → 201
//     ACTIVATING; PCF association created; N4 session installed.
//  2. The SMF pushes N1 Accept + N2 Setup Request Transfer via
//     Namf N1N2MessageTransfer; the accept carries the allocated
//     UE IP and the N2 carries the UPF's N3 F-TEID.
//  3. NORTH-STAR: the first SMF replica dies. A second replica
//     (same UDSF/Postgres) serves Update SM Context with the gNB's
//     Setup Response Transfer → UPF gets the downlink tunnel,
//     200 ACTIVATED.
//  4. The second replica also serves Release → N4 deletion, 204;
//     repeated release → 404.
func TestSMF_PDUSession_Establish_Activate_Failover_Release(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()

	dsn, downPG := startPostgres(t, ctx)
	defer downPG()
	valkeyEP, downVK := startValkey(t, ctx)
	defer downVK()

	udsfApp, err := udsf.NewWithValkey(valkeyEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udsf.NewWithValkey: %v", err)
	}
	udsfCtx, cancelUDSF := context.WithCancel(context.Background())
	udsfDone := make(chan error, 1)
	go func() { udsfDone <- udsfApp.Run(udsfCtx) }()
	defer func() { cancelUDSF(); <-udsfDone }()
	waitReady(t, udsfApp.ProbeAddr())
	udsfEP := "http://" + udsfApp.SBIAddr()

	pcfApp, err := pcf.NewWithDeps(writePolicy(t), udsfEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pcf.NewWithDeps: %v", err)
	}
	pcfCtx, cancelPCF := context.WithCancel(context.Background())
	pcfDone := make(chan error, 1)
	go func() { pcfDone <- pcfApp.Run(pcfCtx) }()
	defer func() { cancelPCF(); <-pcfDone }()
	waitReady(t, pcfApp.ProbeAddr())

	upf, upfAddr := startFakeUPF(t)
	amfSrv, n1n2Ch := startFakeAMF(t)

	// Wire the SMF's optional Nchf charging integration to a fake CHF.
	chfSrv, chfCtr := startFakeCHF(t)
	testCHFEndpoint = chfSrv.URL
	t.Cleanup(func() { testCHFEndpoint = "" })

	smfA, stopA := startSMF(t, dsn, udsfEP, "http://"+pcfApp.SBIAddr(), amfSrv.URL, upfAddr)

	// --- 1. Create SM Context ------------------------------------------
	const supi = "imsi-001010000000001"
	const psi = 5
	n1 := buildEstablishmentRequest(t, psi, 1)
	dnn := "internet"
	psiV := 5
	_ = psiV
	createJSON, _ := json.Marshal(map[string]any{
		"supi":               supi,
		"pduSessionId":       psi,
		"dnn":                dnn,
		"sNssai":             map[string]any{"sst": 1, "sd": "010203"},
		"servingNfId":        "9f7d5a3c-1b2e-4d6f-8a90-123456789abc",
		"servingNetwork":     map[string]any{"mcc": "001", "mnc": "01"},
		"anType":             "3GPP_ACCESS",
		"ratType":            "NR",
		"requestType":        "INITIAL_REQUEST",
		"smContextStatusUri": "http://amf.test/callbacks/sm-context-status/1",
		"n1SmMsg":            map[string]any{"contentId": "n1SmMsg"},
	})
	ct, body, err := sbi.BuildRelated(createJSON, []sbi.BinaryPart{
		{ContentID: "n1SmMsg", ContentType: sbi.ContentType5GNAS, Body: n1},
	})
	if err != nil {
		t.Fatalf("build multipart: %v", err)
	}
	resp, err := http.Post("http://"+smfA.SBIAddr()+"/nsmf-pdusession/v1/sm-contexts", ct, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST sm-contexts: %v", err)
	}
	if resp.StatusCode != http.StatusCreated {
		raw := new(bytes.Buffer)
		_, _ = raw.ReadFrom(resp.Body)
		t.Fatalf("POST sm-contexts: status %d, want 201 (body: %s)", resp.StatusCode, raw.String())
	}
	// The SMF must have opened an Nchf charging session at establishment.
	if got := chfCtr.creates.Load(); got != 1 {
		t.Fatalf("CHF CreateCharging calls = %d, want 1 (SMF is the charging trigger)", got)
	}
	loc := resp.Header.Get("Location")
	var created gen.SmContextCreatedData
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatalf("decode created: %v", err)
	}
	_ = resp.Body.Close()
	if loc == "" {
		t.Fatal("POST sm-contexts: no Location header")
	}
	if created.UpCnxState == nil || *created.UpCnxState != gen.ACTIVATING {
		t.Fatalf("upCnxState = %v, want ACTIVATING", created.UpCnxState)
	}

	// --- 2. N1/N2 arrive at the (fake) AMF ------------------------------
	var cap n1n2Capture
	select {
	case cap = <-n1n2Ch:
	case <-time.After(15 * time.Second):
		t.Fatal("no N1N2MessageTransfer within 15s")
	}
	if len(cap.N1) == 0 || len(cap.N2) == 0 {
		t.Fatalf("N1N2 transfer incomplete: n1=%d n2=%d bytes", len(cap.N1), len(cap.N2))
	}

	// The policy's Session-AMBR ("200 Mbps"/"1 Gbps") reached the UPF
	// as the session-level Create QER (TS 29.244 §7.5.2.5), MBR in
	// kbps (§8.2.8) — plus the per-flow QER for the policy's static
	// PCC rule ("gaming-priority", 5 Mbps) with its QFI.
	upf.mu.Lock()
	qers := append([]pfcp.CreateQER(nil), upf.qers...)
	pdrs := append([]pfcp.CreatePDR(nil), upf.pdrs...)
	upf.mu.Unlock()
	if len(qers) != 2 {
		t.Fatalf("UPF saw %d Create QER IEs at establishment, want session + flow QER", len(qers))
	}
	if qers[0].MBR == nil || qers[0].MBR.UL != 200_000 || qers[0].MBR.DL != 1_000_000 {
		t.Fatalf("Create QER MBR = %+v, want UL=200000 DL=1000000 kbps", qers[0].MBR)
	}
	if qers[1].QFI == nil || qers[1].QFI.Value != 2 ||
		qers[1].MBR == nil || qers[1].MBR.UL != 5_000 || qers[1].MBR.DL != 5_000 {
		t.Fatalf("flow QER = %+v, want QFI 2 with 5000/5000 kbps MBR", qers[1])
	}
	// The full chain composed: PCF decision carried the PCC rule →
	// SMF bound it to QFI 2 → the UPF got the per-flow PDR pair with
	// the SDF filter (TS 29.244 §8.2.5) + QFI alongside the defaults.
	if len(pdrs) != 4 {
		t.Fatalf("UPF saw %d Create PDR IEs at establishment, want default pair + flow pair", len(pdrs))
	}
	flowDL := pdrs[3]
	if len(flowDL.PDI.SDFFilter) != 1 ||
		flowDL.PDI.SDFFilter[0].FlowDescription != "permit out 17 from 10.60.0.5 to any 7777" {
		t.Fatalf("flow DL PDR SDF = %+v, want the policy's flow description", flowDL.PDI.SDFFilter)
	}
	if len(flowDL.PDI.QFI) != 1 || flowDL.PDI.QFI[0].Value != 2 {
		t.Fatalf("flow DL PDR QFI = %+v, want [2]", flowDL.PDI.QFI)
	}
	if flowDL.Precedence.Value != 50 {
		t.Fatalf("flow PDR precedence = %d, want the PCC rule's 50", flowDL.Precedence.Value)
	}
	// The N1 message carries the 4-byte 5GSM header (EPD, PDU
	// session id, PTI, message type); the generated Decode expects
	// it stripped.
	if len(cap.N1) < 4 || cap.N1[0] != 0x2E {
		t.Fatalf("N1 accept: bad 5GSM header %x", cap.N1[:min(4, len(cap.N1))])
	}
	if cap.N1[1] != psi || cap.N1[2] != 1 {
		t.Fatalf("accept psi/pti = %d/%d, want %d/1", cap.N1[1], cap.N1[2], psi)
	}
	var accept nas.PDUSessionEstablishmentAccept
	if err := accept.Decode(cap.N1[4:]); err != nil {
		t.Fatalf("decode N1 accept: %v", err)
	}
	if accept.PDUAddress == nil || len(accept.PDUAddress.Value) != 5 || accept.PDUAddress.Value[0] != 0x01 {
		t.Fatalf("accept PDU address malformed: %v", accept.PDUAddress)
	}
	// The accept carries the dedicated flow's QoS rule (default rule +
	// the "create new QoS rule" entry for QFI 2, TS 24.501 §9.11.4.13)
	// and the QoS flow descriptions IE (§9.11.4.12).
	if len(accept.AuthorizedQoSRules.Value) <= 6 {
		t.Fatalf("accept QoS rules IE = %x, want default + dedicated rule", accept.AuthorizedQoSRules.Value)
	}
	if accept.AuthorizedQoSFlowDescriptions == nil {
		t.Fatal("accept missing Authorized QoS flow descriptions IE for the dedicated flow")
	}
	ueIP := net.IP(accept.PDUAddress.Value[1:5])
	// The UPF owns base+1 (10.45.0.1) as the DNN-side TUN gateway;
	// the SMF allocator therefore seeds UE indices from 2.  Guard the
	// shared address-plan contract here, not merely that an IP exists.
	if ueIP.String() != "10.45.0.2" {
		t.Fatalf("allocated UE IP = %s, want 10.45.0.2 (first UE address after the UPF gateway)", ueIP)
	}
	var transfer ngap.PDUSessionResourceSetupRequestTransfer
	if err := transfer.UnmarshalAPER(cap.N2); err != nil {
		t.Fatalf("decode N2 setup transfer: %v", err)
	}
	foundTNL := false
	for _, ie := range transfer.ProtocolIEs {
		if ie.Value.UPTransportLayerInformation != nil && ie.Value.UPTransportLayerInformation.GTPTunnel != nil {
			g := ie.Value.UPTransportLayerInformation.GTPTunnel
			teid := uint32(g.GTPTEID[0])<<24 | uint32(g.GTPTEID[1])<<16 | uint32(g.GTPTEID[2])<<8 | uint32(g.GTPTEID[3])
			if teid != 0x1234 {
				t.Fatalf("N2 UL TEID = %#x, want 0x1234 (fake UPF's)", teid)
			}
			foundTNL = true
		}
	}
	if !foundTNL {
		t.Fatal("N2 setup transfer missing UL NG-U TNL information")
	}

	// --- 3. NORTH-STAR: replica A dies; replica B activates -------------
	stopA()
	smfB, stopB := startSMF(t, dsn, udsfEP, "http://"+pcfApp.SBIAddr(), amfSrv.URL, upfAddr)
	defer stopB()

	gnbTransfer := &ngap.PDUSessionResourceSetupResponseTransfer{
		DLQosFlowPerTNLInformation: ngap.QosFlowPerTNLInformation{
			UPTransportLayerInformation: ngap.UPTransportLayerInformation{
				Present: ngap.UPTransportLayerInformationPresentGTPTunnel,
				GTPTunnel: &ngap.GTPTunnel{
					TransportLayerAddress: ngap.TransportLayerAddress(asnrt.BitString{Bytes: []byte{192, 168, 1, 1}, BitLength: 32}),
					GTPTEID:               ngap.GTPTEID{0, 0, 0x56, 0x78},
				},
			},
			AssociatedQosFlowList: ngap.AssociatedQosFlowList{
				{QosFlowIdentifier: 1},
			},
		},
	}
	n2rsp, err := gnbTransfer.MarshalAPER()
	if err != nil {
		t.Fatalf("marshal setup response transfer: %v", err)
	}
	updJSON, _ := json.Marshal(map[string]any{
		"n2SmInfo":     map[string]any{"contentId": "n2Rsp"},
		"n2SmInfoType": "PDU_RES_SETUP_RSP",
	})
	uct, ubody, err := sbi.BuildRelated(updJSON, []sbi.BinaryPart{
		{ContentID: "n2Rsp", ContentType: sbi.ContentTypeNGAP, Body: n2rsp},
	})
	if err != nil {
		t.Fatalf("build modify multipart: %v", err)
	}
	ref := supi + "-5"
	modResp, err := http.Post("http://"+smfB.SBIAddr()+"/nsmf-pdusession/v1/sm-contexts/"+ref+"/modify", uct, bytes.NewReader(ubody))
	if err != nil {
		t.Fatalf("POST modify: %v", err)
	}
	if modResp.StatusCode != http.StatusOK {
		raw := new(bytes.Buffer)
		_, _ = raw.ReadFrom(modResp.Body)
		t.Fatalf("POST modify on replica B: status %d, want 200 (body: %s) — SM context must come from UDSF", modResp.StatusCode, raw.String())
	}
	var updated gen.SmContextUpdatedData
	_ = json.NewDecoder(modResp.Body).Decode(&updated)
	_ = modResp.Body.Close()
	if updated.UpCnxState == nil || *updated.UpCnxState != gen.ACTIVATED {
		t.Fatalf("upCnxState after modify = %v, want ACTIVATED", updated.UpCnxState)
	}
	upf.mu.Lock()
	nAct := len(upf.activations)
	var act pfcp.OuterHeaderCreation
	if nAct > 0 {
		act = upf.activations[0]
	}
	upf.mu.Unlock()
	if nAct != 1 {
		t.Fatalf("UPF activations = %d, want 1", nAct)
	}
	if act.TEID != 0x5678 || act.IPv4.String() != "192.168.1.1" {
		t.Fatalf("UPF outer header = teid %#x ip %s, want 0x5678 / 192.168.1.1", act.TEID, act.IPv4)
	}

	// --- 4. Release on replica B ----------------------------------------
	relResp, err := http.Post("http://"+smfB.SBIAddr()+"/nsmf-pdusession/v1/sm-contexts/"+ref+"/release", "application/json", nil)
	if err != nil {
		t.Fatalf("POST release: %v", err)
	}
	_ = relResp.Body.Close()
	if relResp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST release: status %d, want 204", relResp.StatusCode)
	}
	upf.mu.Lock()
	nDel := upf.deletions
	upf.mu.Unlock()
	if nDel != 1 {
		t.Fatalf("UPF deletions = %d, want 1", nDel)
	}
	// Replica B must have closed the Nchf charging session — the
	// chargingRef came from the UDSF-held SM context, not pod memory.
	if got := chfCtr.releases.Load(); got != 1 {
		t.Fatalf("CHF ReleaseCharging calls = %d, want 1 (charging ref must come from UDSF)", got)
	}
	relResp2, err := http.Post("http://"+smfB.SBIAddr()+"/nsmf-pdusession/v1/sm-contexts/"+ref+"/release", "application/json", nil)
	if err != nil {
		t.Fatalf("POST release (2nd): %v", err)
	}
	_ = relResp2.Body.Close()
	if relResp2.StatusCode != http.StatusNotFound {
		t.Fatalf("POST release (2nd): status %d, want 404", relResp2.StatusCode)
	}
}
