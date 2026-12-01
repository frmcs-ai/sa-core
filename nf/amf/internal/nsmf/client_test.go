package nsmf

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	nas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nsmf_pdusession"
	"github.com/makemytechnology/mmt-studio-core/infra/sbi"
	"github.com/makemytechnology/mmt-studio-core/platform/nfpool"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

func TestCreateSMContextPreservesN1FromMultipartCreateError(t *testing.T) {
	statusN1, err := (&nas.FivegsmStatus{
		PDUSessionID: 5, PTI: 0, Cause5GSM: nas.FiveGSMCause{Value: 81},
	}).Encode()
	if err != nil {
		t.Fatalf("encode 5GSM STATUS: %v", err)
	}
	server := httptest.NewServer(h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		status := http.StatusForbidden
		cause := "N1_SM_ERROR"
		body := gen.SmContextCreateError{
			Error:   common.ProblemDetails{Status: &status, Cause: &cause},
			N1SmMsg: &common.RefToBinaryData{ContentId: "n1SmMsg"},
		}
		jsonBody, marshalErr := json.Marshal(body)
		if marshalErr != nil {
			t.Error(marshalErr)
			return
		}
		contentType, payload, buildErr := sbi.BuildRelated(jsonBody, []sbi.BinaryPart{{
			ContentID: "n1SmMsg", ContentType: sbi.ContentType5GNAS, Body: statusN1,
		}})
		if buildErr != nil {
			t.Error(buildErr)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(status)
		_, _ = w.Write(payload)
	}), &http2.Server{}))
	defer server.Close()

	client, err := New(Config{Endpoint: server.URL})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer client.sbi.CloseIdleConnections()
	_, err = client.CreateSMContext(context.Background(), CreateParams{
		SUPI: "imsi-001010000000001", PDUSessionID: 5, DNN: "internet", N1SM: []byte{1},
	})
	var createErr *CreateError
	if !errors.As(err, &createErr) {
		t.Fatalf("error=%T %v, want *CreateError", err, err)
	}
	if createErr.Status != http.StatusForbidden || createErr.Cause != "N1_SM_ERROR" {
		t.Fatalf("CreateError=%+v", createErr)
	}
	if !bytes.Equal(createErr.N1SM, statusN1) {
		t.Fatalf("N1=%x, want %x", createErr.N1SM, statusN1)
	}
}

type requestOperation struct {
	name string
	run  func(*Client) error
}

// Opaque N1/N2 bytes are only transport-body fixtures here. These routing
// regressions do not certify the NAS/NGAP payload or replace an SMF test.
func requestOperations() []requestOperation {
	ctx := context.Background()
	return []requestOperation{
		{"create", func(c *Client) error {
			_, err := c.CreateSMContext(ctx, CreateParams{SUPI: "imsi-001010000000001", PDUSessionID: 1, DNN: "internet", N1SM: []byte{1}})
			return err
		}},
		{"n1", func(c *Client) error { return c.UpdateSMContextN1(ctx, "ctx-1", []byte{1}) }},
		{"n2", func(c *Client) error { return c.UpdateSMContextN2(ctx, "ctx-1", []byte{1}) }},
		{"n2-modify", func(c *Client) error { return c.UpdateSMContextN2Modify(ctx, "ctx-1", []byte{1}, false) }},
		{"up-connection", func(c *Client) error { return c.UpdateSMContextUpCnx(ctx, "ctx-1", "DEACTIVATED") }},
		{"release", func(c *Client) error { return c.ReleaseSMContext(ctx, "ctx-1") }},
	}
}

func testPool(t *testing.T, discover nfpool.DiscoverFunc) *nfpool.Pool {
	t.Helper()
	p, err := nfpool.New(nfpool.Config{Target: "SMF", Discover: discover})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

type rejectRoundTripper struct{ calls atomic.Int32 }

func (r *rejectRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	r.calls.Add(1)
	return nil, errors.New("unexpected HTTP side effect")
}

func TestDiscoveryOnlyWithoutCandidateRejectsEveryOperationBeforeHTTP(t *testing.T) {
	p := testPool(t, func(context.Context) ([]nfpool.Instance, error) { return nil, nil })
	c, err := New(Config{NFPool: p})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.sbi.CloseIdleConnections)
	transport := &rejectRoundTripper{}
	c.httpCli.Transport = transport
	for _, op := range requestOperations() {
		t.Run(op.name, func(t *testing.T) {
			if err := op.run(c); err == nil || !strings.Contains(err.Error(), "no discovered SMF") {
				t.Fatalf("operation error=%v, want no discovered SMF", err)
			}
		})
	}
	if transport.calls.Load() != 0 {
		t.Fatal("empty discovery pool attempted HTTP")
	}
	if _, err := New(Config{}); err == nil {
		t.Fatal("missing static endpoint and discovery pool accepted")
	}
}

func TestNsmfUsesActualDiscoveredOrStaticEndpoint(t *testing.T) {
	for _, discoveryOnly := range []bool{false, true} {
		t.Run(map[bool]string{false: "static", true: "discovery-only"}[discoveryOnly], func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.ProtoMajor != 2 || r.Method != http.MethodPost {
					t.Errorf("request was %s %s", r.Proto, r.Method)
				}
				switch r.URL.Path {
				case "/nsmf-pdusession/v1/sm-contexts":
					w.Header().Set("Location", "/nsmf-pdusession/v1/sm-contexts/ctx-1")
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusCreated)
					if err := json.NewEncoder(w).Encode(gen.SmContextCreatedData{}); err != nil {
						t.Error(err)
					}
				case "/nsmf-pdusession/v1/sm-contexts/ctx-1/modify", "/nsmf-pdusession/v1/sm-contexts/ctx-1/release":
					w.WriteHeader(http.StatusNoContent)
				default:
					t.Errorf("unexpected request path %q", r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}
			}), &http2.Server{}))
			defer server.Close()
			cfg := Config{Endpoint: server.URL}
			var found []nfpool.Instance
			if discoveryOnly {
				cfg.Endpoint = ""
				cfg.NFPool = testPool(t, func(context.Context) ([]nfpool.Instance, error) { return found, nil })
			}
			c, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer c.sbi.CloseIdleConnections()
			if discoveryOnly {
				if err := c.ReleaseSMContext(context.Background(), "ctx-1"); err == nil || calls.Load() != 0 {
					t.Fatal("unpopulated discovery pool did not fail closed")
				}
				u, err := url.Parse(server.URL)
				if err != nil {
					t.Fatal(err)
				}
				found = []nfpool.Instance{{ID: "smf-1", Scheme: u.Scheme, Host: u.Host, Status: nfpool.StatusRegistered, Capacity: 1}}
				if err := cfg.NFPool.Refresh(context.Background()); err != nil {
					t.Fatal(err)
				}
			}
			for _, op := range requestOperations() {
				if err := op.run(c); err != nil {
					t.Fatalf("%s: %v", op.name, err)
				}
			}
			if got := calls.Load(); got != int32(len(requestOperations())) {
				t.Fatalf("HTTP requests=%d", got)
			}
			if discoveryOnly {
				ctx := nfpool.WithInstance(context.Background(), "missing-smf")
				if err := c.ReleaseSMContext(ctx, "ctx-1"); err == nil || !strings.Contains(err.Error(), "pinned") {
					t.Fatalf("missing instance pin error=%v", err)
				}
				if got := calls.Load(); got != int32(len(requestOperations())) {
					t.Fatal("missing instance pin reached another SMF")
				}
			}
		})
	}
}

func TestDiscoveryOnlyRejectsMalformedInstanceBeforeHTTP(t *testing.T) {
	for _, in := range []nfpool.Instance{
		{Scheme: "http", Host: "127.0.0.1:1"},
		{ID: "smf-1", Scheme: "ftp", Host: "127.0.0.1:1"},
		{ID: "smf-1", Scheme: "http", Host: "127.0.0.1:1/extra"},
		{ID: "smf-1", Scheme: "http", Host: "user@127.0.0.1:1"},
	} {
		p := testPool(t, func(context.Context) ([]nfpool.Instance, error) { return []nfpool.Instance{in}, nil })
		if err := p.Refresh(context.Background()); err != nil {
			t.Fatal(err)
		}
		c, err := New(Config{NFPool: p})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.sbi.CloseIdleConnections)
		transport := &rejectRoundTripper{}
		c.httpCli.Transport = transport
		if err := c.ReleaseSMContext(context.Background(), "ctx-1"); err == nil {
			t.Fatalf("malformed discovered instance accepted: %+v", in)
		}
		if transport.calls.Load() != 0 {
			t.Fatal("malformed discovered instance attempted HTTP")
		}
	}
}
