// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package nssf_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnssf_nsselection"
	"github.com/makemytechnology/mmt-studio-core/nf/nssf"
)

// samplePolicy is the YAML the test rig writes to a temp file +
// loads into the NSSF. Covers three scenarios:
//
//   1. PLMN 20289, default rule → eMBB only.
//   2. PLMN 20289, TAC 000001, IoT request → IoT slice + redirect
//      to AMF set "iot-amf".
//   3. PLMN 99999 (unknown) → falls back to Default.
const samplePolicy = `
default:
  - { sst: 1 }   # eMBB
rules:
  - plmns: ["20289"]
    tacs: ["000001"]
    whenRequestedAny:
      - { sst: 2 }   # URLLC
    allowedNssai:
      - { sst: 2 }
    targetAmfSet: "iot-amf"
  - plmns: ["20289"]
    allowedNssai:
      - { sst: 1 }
`

func writePolicy(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(p, []byte(samplePolicy), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	return p
}

func startNSSF(t *testing.T) (*nssf.App, func()) {
	t.Helper()
	app, err := nssf.NewWithPolicy(writePolicy(t), "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("nssf.NewWithPolicy: %v", err)
	}
	cctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(cctx) }()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + app.ProbeAddr() + "/readyz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				goto ready
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done
	t.Fatal("NSSF never became ready")
	return nil, nil
ready:
	var once sync.Once
	return app, func() { once.Do(func() { cancel(); <-done }) }
}

// nssfGet hits NSSelectionGet with the supplied parameters. Because
// the spec's GET-with-complex-objects has no canonical encoding in
// OpenAPI form-style for nested arrays, the NSSF (per the
// free5gc/open5gs operator convention) accepts URL-escaped JSON for
// `tai` and `slice-info-request-for-registration`.
func nssfGet(t *testing.T, base, plmn, tac string, requested, subscribed []int) (gen.AuthorizedNetworkSliceInfo, int) {
	t.Helper()

	sub := make([]gen.SubscribedSnssai, 0, len(subscribed))
	for _, sst := range subscribed {
		sub = append(sub, gen.SubscribedSnssai{SubscribedSnssai: common.Snssai{Sst: sst}})
	}
	reqNssai := make(common.SnssaiList, 0, len(requested))
	for _, sst := range requested {
		reqNssai = append(reqNssai, common.Snssai{Sst: sst})
	}
	sliceJSON, _ := json.Marshal(gen.SliceInfoForRegistration{
		RequestedNssai:  &reqNssai,
		SubscribedNssai: &sub,
	})

	mcc, mnc := plmn[:3], plmn[3:]
	taiJSON, _ := json.Marshal(gen.Tai{
		PlmnId: common.PlmnId{Mcc: mcc, Mnc: mnc},
		Tac:    tac,
	})

	q := url.Values{}
	q.Set("nf-type", "AMF")
	q.Set("nf-id", "00000000-0000-0000-0000-000000000001")
	q.Set("slice-info-request-for-registration", string(sliceJSON))
	q.Set("tai", string(taiJSON))

	resp, err := http.Get(base + "/nnssf-nsselection/v2/network-slice-information?" + q.Encode())
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	var out gen.AuthorizedNetworkSliceInfo
	if resp.StatusCode == http.StatusOK {
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode: %v", err)
		}
	}
	return out, resp.StatusCode
}

func TestNSSF_RegistrationDecisions(t *testing.T) {
	app, stop := startNSSF(t)
	defer stop()
	base := "http://" + app.SBIAddr()

	// Case 1: PLMN 20289, default rule fires → allowed = [eMBB(sst=1)].
	got, status := nssfGet(t, base, "20289", "000099", []int{1}, []int{1, 2})
	if status != http.StatusOK {
		t.Fatalf("case 1 status=%d, want 200", status)
	}
	if got.AllowedNssaiList == nil || len(*got.AllowedNssaiList) != 1 {
		t.Fatalf("case 1 allowedNssaiList = %#v", got.AllowedNssaiList)
	}
	allow := (*got.AllowedNssaiList)[0]
	if allow.AccessType != "3GPP_ACCESS" {
		t.Fatalf("case 1 accessType=%s, want 3GPP_ACCESS", allow.AccessType)
	}
	if len(allow.AllowedSnssaiList) != 1 || allow.AllowedSnssaiList[0].AllowedSnssai.Sst != 1 {
		t.Fatalf("case 1 allowed sst = %#v, want sst=1", allow.AllowedSnssaiList)
	}
	if got.TargetAmfSet != nil {
		t.Fatalf("case 1 should NOT set targetAmfSet, got %s", *got.TargetAmfSet)
	}

	// Case 2: PLMN 20289, TAC 000001, IoT (sst=2) requested + subscribed → URLLC slice + redirect.
	got, status = nssfGet(t, base, "20289", "000001", []int{2}, []int{1, 2})
	if status != http.StatusOK {
		t.Fatalf("case 2 status=%d, want 200", status)
	}
	allow = (*got.AllowedNssaiList)[0]
	if len(allow.AllowedSnssaiList) != 1 || allow.AllowedSnssaiList[0].AllowedSnssai.Sst != 2 {
		t.Fatalf("case 2 allowed sst = %#v, want sst=2", allow.AllowedSnssaiList)
	}
	if got.TargetAmfSet == nil || *got.TargetAmfSet != "iot-amf" {
		t.Fatalf("case 2 targetAmfSet = %v, want iot-amf", got.TargetAmfSet)
	}

	// Case 3: Unknown PLMN, request sst=1, subscribed sst=1 → falls back to Default rule.
	got, status = nssfGet(t, base, "99999", "000001", []int{1}, []int{1})
	if status != http.StatusOK {
		t.Fatalf("case 3 status=%d, want 200", status)
	}
	allow = (*got.AllowedNssaiList)[0]
	if len(allow.AllowedSnssaiList) != 1 || allow.AllowedSnssaiList[0].AllowedSnssai.Sst != 1 {
		t.Fatalf("case 3 fallback returned %#v, want sst=1", allow.AllowedSnssaiList)
	}

	// Case 4: Subscribed has NO slice that intersects with Default → 403.
	_, status = nssfGet(t, base, "99999", "000001", []int{2}, []int{2})
	if status != http.StatusForbidden {
		t.Fatalf("case 4 status=%d, want 403", status)
	}
}
