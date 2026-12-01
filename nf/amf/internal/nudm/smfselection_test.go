// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package nudm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/google/uuid"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/subscription"
)

func newSMFSelectionClient(t *testing.T, body string) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/nudm-sdm/v2/imsi-001010000000001/smf-select-data" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	cli, err := New(Config{Endpoint: srv.URL,
		AMFInstanceID: uuid.MustParse("6c455a20-0000-4000-8000-000000000001"),
		MCC:           "001", MNC: "01", AMFIDHex: "000040", CallbackBase: "http://amf.test"})
	if err != nil {
		t.Fatal(err)
	}
	cli.http = srv.Client()
	return cli
}

func TestGetSMFSelectionSubscriptionData_CompleteFixture(t *testing.T) {
	cli := newSMFSelectionClient(t, `{"subscribedSnssaiInfos":{
		"1-010203":{"dnnInfos":[{"dnn":"configured.example","defaultDnnIndicator":true},{"dnn":"ims"}]},
		"2":{"dnnInfos":[{"dnn":"operations.example","defaultDnnIndicator":true}]}
	}}`)
	got, err := cli.GetSMFSelectionSubscriptionData(context.Background(), "imsi-001010000000001")
	if err != nil {
		t.Fatal(err)
	}
	want := subscription.SMFSelectionData{DNNsBySNSSAI: map[subscription.SNSSAI][]subscription.DNNInfo{
		{SST: 1, SD: "010203"}: {{DNN: "configured.example", Default: true}, {DNN: "ims"}},
		{SST: 2}:               {{DNN: "operations.example", Default: true}},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("smf-select-data = %+v, want %+v", got, want)
	}
}

func TestGetSMFSelectionSubscriptionData_RejectsMalformedData(t *testing.T) {
	for name, body := range map[string]string{
		"missing map":                `{}`,
		"invalid SST":                `{"subscribedSnssaiInfos":{"0":{"dnnInfos":[{"dnn":"a.example"}]}}}`,
		"reserved SD":                `{"subscribedSnssaiInfos":{"1-FFFFFF":{"dnnInfos":[{"dnn":"a.example"}]}}}`,
		"missing DNN list":           `{"subscribedSnssaiInfos":{"1":{}}}`,
		"invalid DNN":                `{"subscribedSnssaiInfos":{"1":{"dnnInfos":[{"dnn":"-invalid"}]}}}`,
		"duplicate DNN":              `{"subscribedSnssaiInfos":{"1":{"dnnInfos":[{"dnn":"a.example"},{"dnn":"A.EXAMPLE"}]}}}`,
		"normalized duplicate slice": `{"subscribedSnssaiInfos":{"1-a1b2c3":{"dnnInfos":[{"dnn":"a.example"}]},"1-A1B2C3":{"dnnInfos":[{"dnn":"b.example"}]}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			cli := newSMFSelectionClient(t, body)
			if _, err := cli.GetSMFSelectionSubscriptionData(context.Background(), "imsi-001010000000001"); err == nil {
				t.Fatal("malformed SMF-selection subscription was accepted")
			}
		})
	}
}
