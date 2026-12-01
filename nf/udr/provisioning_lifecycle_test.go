package udr_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestUDR_ProvisioningLifecycle uses the generated HTTP route and real Postgres.
// Contract: docs/testing/subscriber-fixture-lifecycle.md, not a 3GPP deletion procedure.
func TestUDR_ProvisioningLifecycle(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	dsn, stopDB := startPostgres(t, ctx)
	defer stopDB()
	app, stopApp, done := startApp(t, dsn)
	defer func() { stopApp(); <-done }()
	base := "http://" + app.SBIAddr()
	supi := "imsi-001010000000001"
	other := "imsi-001010000000002"
	rows := []struct{ dataset, path, body string }{
		{"authentication-subscription", authSubURL, `{"authenticationMethod":"5G_AKA","encPermanentKey":"11111111111111111111111111111111","encOpcKey":"22222222222222222222222222222222"}`},
		{"am-data", amDataURL, `{"subscribedUeAmbr":{"uplink":"10 Mbps","downlink":"20 Mbps"}}`},
		{"smf-selection-subscription-data", smfSelURL, `{"subscribedSnssaiInfos":{"1":{"dnnInfos":[{"dnn":"internet"}]}}}`},
		{"sm-data", smDataURL, `[{"singleNssai":{"sst":1},"dnnConfigurations":{}}]`},
	}
	request := func(method, path, body string, expected int) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != expected {
			t.Fatalf("%s %s: %d want %d: %s", method, path, resp.StatusCode, expected, data)
		}
	}
	for _, row := range rows {
		request("PUT", fmt.Sprintf(row.path, supi), row.body, 204)
		request("PUT", fmt.Sprintf(row.path, other), row.body, 204)
		request("GET", fmt.Sprintf(row.path, supi), "", 200)
	}
	for _, row := range rows {
		path := "/oam/subscription-data/" + supi + "/" + row.dataset
		request("DELETE", path, "", 204)
		request("DELETE", path, "", 204)
		request("GET", fmt.Sprintf(row.path, supi), "", 404)
		request("GET", fmt.Sprintf(row.path, other), "", 200)
	}
}

// TestUDR_TesterAdapterLifecycle exercises the sibling product's actual built-in
// Nudr adapter against HTTP + Postgres. Python/requests and the sibling source
// tree are explicit integration-test prerequisites, not runtime fallbacks.
func TestUDR_TesterAdapterLifecycle(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("cross-product adapter integration requires python3 and requests")
	}
	testerRoot, err := filepath.Abs("../../../mmt-studio-sa-tester")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(testerRoot, "src/dataaccess/adapters/nudr.py")); err != nil {
		t.Skip("sibling SA tester source required for cross-product adapter integration")
	}
	if err := exec.Command(python, "-c", "import requests").Run(); err != nil {
		t.Skip("cross-product adapter integration requires Python requests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	dsn, stopDB := startPostgres(t, ctx)
	defer stopDB()
	app, stopApp, done := startApp(t, dsn)
	defer func() { stopApp(); <-done }()
	const script = `
from dataclasses import replace
from src.dataaccess.adapters.nudr import NudrBackend
from src.dataaccess.dto import SubscriberSpec, Slice
from src.dataaccess.lifecycle import SubscriberFixture
store = NudrBackend()
original = SubscriberSpec(imsi="001010000000010", k="11"*16, opc="22"*16, sqn=42,
    slices=[Slice(sst=1, default=True, dnns=["internet"])], default_5qi=7, default_arp=5,
    ambr_ul_kbps=25000, ambr_dl_kbps=60000)
assert store.provision_subscriber(original).ok
snapshot = store.snapshot_subscriber(original.imsi)
first = replace(original, sqn=3, default_5qi=9, ambr_ul_kbps=50000)
second = replace(first, imsi="001010000000011")
fixture = SubscriberFixture(store, [first, second])
fixture.prepare()
assert store.get_subscriber(first.imsi) == first
assert store.get_subscriber(second.imsi) == second
fixture.cleanup()
assert store.snapshot_subscriber(original.imsi) == snapshot
assert store.get_subscriber(second.imsi) is None
assert store.delete_subscriber(original.imsi).ok
assert store.get_subscriber(original.imsi) is None
print("Nudr adapter: 2 subscribers provisioned/read back; complete original restored; owned new removed")
`
	cmd := exec.CommandContext(ctx, python, "-c", script)
	cmd.Dir = testerRoot
	cmd.Env = append(os.Environ(), "SA_NUDR_URL=http://"+app.SBIAddr(), "SA_NUDR_PLMN=00101")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("built-in tester adapter failed: %v\n%s", err, output)
	}
	t.Log(string(output))
}
