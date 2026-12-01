// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nsmsf_smservice"
	"github.com/makemytechnology/mmt-studio-core/nf/smsf/internal/nassms"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// memState is an in-memory StateClient double — the same records are
// visible to every Handlers instance sharing it, which is exactly the
// property the UDSF gives two SMSF replicas.
type memState struct {
	mu   sync.Mutex
	recs map[string]state.Record
}

func newMemState() *memState { return &memState{recs: map[string]state.Record{}} }

func skey(realm, storage, id string) string { return realm + "/" + storage + "/" + id }

func (m *memState) PutRecord(_ context.Context, realm, storage, recordID string, r state.Record) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recs[skey(realm, storage, recordID)] = r
	return nil
}

func (m *memState) GetRecord(_ context.Context, realm, storage, recordID string) (state.Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.recs[skey(realm, storage, recordID)]
	if !ok {
		return state.Record{}, state.ErrNotFound
	}
	return r, nil
}

func (m *memState) DeleteRecord(_ context.Context, realm, storage, recordID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.recs[skey(realm, storage, recordID)]; !ok {
		return state.ErrNotFound
	}
	delete(m.recs, skey(realm, storage, recordID))
	return nil
}

func (m *memState) get(realm, storage, id string) (state.Record, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.recs[skey(realm, storage, id)]
	return r, ok
}

// fakeDeliverer records downlink N1 payloads; failAfter > 0 makes the
// (failAfter+1)-th and later sends fail.
type fakeDeliverer struct {
	mu        sync.Mutex
	payloads  [][]byte
	failAfter int // 0 = never fail
}

func (f *fakeDeliverer) DeliverSMS(_ context.Context, _ string, n1 []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failAfter > 0 && len(f.payloads) >= f.failAfter {
		return errors.New("amf unavailable")
	}
	f.payloads = append(f.payloads, append([]byte(nil), n1...))
	return nil
}

func (f *fakeDeliverer) captured() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([][]byte, len(f.payloads))
	copy(out, f.payloads)
	return out
}

// fakeCharger counts charge events and hands out sequential refs.
type fakeCharger struct {
	mu   sync.Mutex
	refs []string
}

func (f *fakeCharger) ChargeSMS(_ context.Context, _ string, _ bool) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ref := fmt.Sprintf("chg-%d", len(f.refs)+1)
	f.refs = append(f.refs, ref)
	return ref, nil
}

func (f *fakeCharger) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.refs)
}

const testSUPI = "imsi-001010000000001"

// newTestServer builds a Handlers over st with an active UE context
// and returns its HTTP test server.
func newTestServer(t *testing.T, st *memState, amf *fakeDeliverer, chf *fakeCharger) *httptest.Server {
	t.Helper()
	h := New(st, slog.Default())
	if amf != nil {
		h.WithAMF(amf)
	}
	if chf != nil {
		h.WithCharging(chf)
	}
	raw, _ := json.Marshal(UeContext{Created: time.Now().UTC()})
	if err := st.PutRecord(context.Background(), realm, storage, testSUPI, state.Record{Body: raw}); err != nil {
		t.Fatalf("seed UE context: %v", err)
	}
	srv := httptest.NewServer(Router(h))
	t.Cleanup(srv.Close)
	return srv
}

// moSegmentPayload builds an MO RP-DATA carrying an SMS-SUBMIT
// segment to "+123": TP-UDHI set, 8-bit-data DCS, 8-bit-reference
// concatenation UDH (TS 23.040 §9.2.3.24.1) + ASCII body.
func moSegmentPayload(rpRef, concatRef byte, total, seq int, body string) []byte {
	tpdu := []byte{0x41, 0x00, 0x03, 0x91, 0x21, 0xF3, 0x00, 0x04}
	tpdu = append(tpdu, byte(6+len(body)))                                   // TP-UDL octets: UDH field + body
	tpdu = append(tpdu, 0x05, 0x00, 0x03, concatRef, byte(total), byte(seq)) // UDHL + concat IE
	tpdu = append(tpdu, []byte(body)...)
	rp := []byte{0x00, rpRef, 0x00, 0x00, byte(len(tpdu))}
	return append(rp, tpdu...)
}

func postSegment(t *testing.T, srv *httptest.Server, recID string, payload []byte) int {
	t.Helper()
	rec, _ := json.Marshal(gen.SmsRecordData{SmsRecordId: recID, SmsPayload: &payload})
	resp, err := http.Post(srv.URL+"/ue-contexts/"+testSUPI+"/sendsms", "application/json", bytes.NewReader(rec))
	if err != nil {
		t.Fatalf("POST sendsms %s: %v", recID, err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// TestMOReassembly_OutOfOrder — three segments arriving 2,3,1 yield
// ONE reassembled sms-log record (keyed by the completing segment's
// record ID), charged per segment, with the reassembly record removed.
// Every segment is RP-ACKed individually (TS 24.011 §7.3.2 — the
// transport is per short message).
func TestMOReassembly_OutOfOrder(t *testing.T) {
	st := newMemState()
	amf := &fakeDeliverer{}
	chf := &fakeCharger{}
	srv := newTestServer(t, st, amf, chf)

	for _, s := range []struct {
		recID string
		seq   int
		body  string
	}{
		{"rec-s2", 2, "world"},
		{"rec-s3", 3, "!"},
		{"rec-s1", 1, "hello "},
	} {
		if code := postSegment(t, srv, s.recID, moSegmentPayload(0x10, 0x2A, 3, s.seq, s.body)); code != http.StatusNoContent {
			t.Fatalf("segment %d: status %d, want 204", s.seq, code)
		}
	}

	rec, ok := st.get(realm, storageSMS, "rec-s1")
	if !ok {
		t.Fatal("no reassembled sms-log record under the completing segment's ID")
	}
	var msg DeliveredSMS
	if err := json.Unmarshal(rec.Body, &msg); err != nil {
		t.Fatalf("decode sms-log record: %v", err)
	}
	if msg.Text != "hello world!" {
		t.Fatalf("reassembled text = %q, want %q", msg.Text, "hello world!")
	}
	if msg.Segments != 3 || msg.Destination != "+123" || msg.Origin != testSUPI {
		t.Fatalf("assembled record = %+v, want 3 segments to +123", msg)
	}
	if len(msg.ChargingRefs) != 3 {
		t.Fatalf("chargingRefs = %v, want 3 per-segment refs", msg.ChargingRefs)
	}
	if chf.count() != 3 {
		t.Fatalf("charge events = %d, want 3 (one per segment)", chf.count())
	}
	// No stray per-segment sms-log entries.
	for _, id := range []string{"rec-s2", "rec-s3"} {
		if _, ok := st.get(realm, storageSMS, id); ok {
			t.Fatalf("segment %s has its own sms-log record; segments must reassemble into one", id)
		}
	}
	// Reassembly record removed on completion.
	key := reasmKey(testSUPI, "+123", &nassms.ConcatInfo{Ref: 0x2A})
	if _, ok := st.get(realm, storageReasm, key); ok {
		t.Fatal("reassembly record still present after completion")
	}
	// Three RP-ACK downlinks (one per accepted segment).
	acks := amf.captured()
	if len(acks) != 3 {
		t.Fatalf("%d downlink payloads, want 3 RP-ACKs", len(acks))
	}
	for i, ack := range acks {
		cp, err := nassms.DecodeCP(ack)
		if err != nil {
			t.Fatalf("ack %d DecodeCP: %v", i, err)
		}
		if rp, err := nassms.DecodeRP(cp.UserData); err != nil || rp.MTI != nassms.RPAckNetToMS {
			t.Fatalf("ack %d is not an RP-ACK: %v / %+v", i, err, rp)
		}
	}
}

// TestMOReassembly_DuplicateIdempotent — a re-sent segment is re-acked
// but neither stored nor charged again.
func TestMOReassembly_DuplicateIdempotent(t *testing.T) {
	st := newMemState()
	amf := &fakeDeliverer{}
	chf := &fakeCharger{}
	srv := newTestServer(t, st, amf, chf)

	if code := postSegment(t, srv, "rec-a", moSegmentPayload(0x10, 0x31, 2, 1, "part1 ")); code != http.StatusNoContent {
		t.Fatalf("segment 1: status %d, want 204", code)
	}
	if code := postSegment(t, srv, "rec-a-dup", moSegmentPayload(0x11, 0x31, 2, 1, "part1 ")); code != http.StatusNoContent {
		t.Fatalf("duplicate segment: status %d, want 204 (idempotent)", code)
	}
	if chf.count() != 1 {
		t.Fatalf("charge events after duplicate = %d, want 1", chf.count())
	}
	if len(amf.captured()) != 2 {
		t.Fatalf("downlinks = %d, want 2 (duplicate still RP-ACKed)", len(amf.captured()))
	}
	// Completing the message still works and charges only the two
	// distinct segments.
	if code := postSegment(t, srv, "rec-b", moSegmentPayload(0x12, 0x31, 2, 2, "part2")); code != http.StatusNoContent {
		t.Fatalf("segment 2: status %d, want 204", code)
	}
	rec, ok := st.get(realm, storageSMS, "rec-b")
	if !ok {
		t.Fatal("no reassembled record after completion")
	}
	var msg DeliveredSMS
	_ = json.Unmarshal(rec.Body, &msg)
	if msg.Text != "part1 part2" || len(msg.ChargingRefs) != 2 {
		t.Fatalf("assembled = %+v, want 'part1 part2' with 2 refs", msg)
	}
}

// TestMOReassembly_TotalMismatchRestarts — a segment whose total
// disagrees with the stored record restarts the reassembly (TS 23.040
// §9.2.3.24.1: the total remains constant per concatenated SM).
func TestMOReassembly_TotalMismatchRestarts(t *testing.T) {
	st := newMemState()
	srv := newTestServer(t, st, &fakeDeliverer{}, nil)

	if code := postSegment(t, srv, "rec-1", moSegmentPayload(0x10, 0x40, 3, 1, "old")); code != http.StatusNoContent {
		t.Fatalf("segment: status %d, want 204", code)
	}
	// Same ref, different total ⇒ restart with only the new segment.
	if code := postSegment(t, srv, "rec-2", moSegmentPayload(0x11, 0x40, 2, 1, "new ")); code != http.StatusNoContent {
		t.Fatalf("mismatched segment: status %d, want 204", code)
	}
	if code := postSegment(t, srv, "rec-3", moSegmentPayload(0x12, 0x40, 2, 2, "message")); code != http.StatusNoContent {
		t.Fatalf("segment 2: status %d, want 204", code)
	}
	rec, ok := st.get(realm, storageSMS, "rec-3")
	if !ok {
		t.Fatal("no reassembled record after restart + completion")
	}
	var msg DeliveredSMS
	_ = json.Unmarshal(rec.Body, &msg)
	if msg.Text != "new message" || msg.Segments != 2 {
		t.Fatalf("assembled after restart = %+v, want 'new message' from 2 segments", msg)
	}
}

// TestMOReassembly_TTL — the reassembly record carries the 10-minute
// abandonment TTL (operational choice; UDSF/Valkey enforce expiry).
func TestMOReassembly_TTL(t *testing.T) {
	st := newMemState()
	srv := newTestServer(t, st, nil, nil)

	before := time.Now().UTC()
	if code := postSegment(t, srv, "rec-1", moSegmentPayload(0x10, 0x50, 2, 1, "half")); code != http.StatusNoContent {
		t.Fatalf("segment: status %d, want 204", code)
	}
	key := reasmKey(testSUPI, "+123", &nassms.ConcatInfo{Ref: 0x50})
	rec, ok := st.get(realm, storageReasm, key)
	if !ok {
		t.Fatal("no reassembly record after first segment")
	}
	if rec.TTL.Before(before.Add(reassemblyTTL-time.Minute)) || rec.TTL.After(before.Add(reassemblyTTL+time.Minute)) {
		t.Fatalf("reassembly TTL = %v, want ≈ now+%v", rec.TTL, reassemblyTTL)
	}
	// The incomplete message never reaches the sms-log.
	if _, ok := st.get(realm, storageSMS, "rec-1"); ok {
		t.Fatal("incomplete reassembly leaked into the sms-log")
	}
}

// TestMOReassembly_PodRestart — segments 1+2 arrive at one Handlers
// instance, segment 3 at a FRESH instance over the same store (the
// UDSF failover shape): the reassembly completes from the reloaded
// record.
func TestMOReassembly_PodRestart(t *testing.T) {
	st := newMemState()
	srvA := newTestServer(t, st, nil, nil)
	if code := postSegment(t, srvA, "rec-1", moSegmentPayload(0x10, 0x60, 3, 1, "a-")); code != http.StatusNoContent {
		t.Fatalf("segment 1: status %d, want 204", code)
	}
	if code := postSegment(t, srvA, "rec-2", moSegmentPayload(0x11, 0x60, 3, 2, "b-")); code != http.StatusNoContent {
		t.Fatalf("segment 2: status %d, want 204", code)
	}
	srvA.Close() // replica A dies mid-reassembly

	srvB := newTestServer(t, st, nil, nil)
	if code := postSegment(t, srvB, "rec-3", moSegmentPayload(0x12, 0x60, 3, 3, "c")); code != http.StatusNoContent {
		t.Fatalf("segment 3 on replica B: status %d, want 204", code)
	}
	rec, ok := st.get(realm, storageSMS, "rec-3")
	if !ok {
		t.Fatal("no reassembled record after replica restart")
	}
	var msg DeliveredSMS
	_ = json.Unmarshal(rec.Body, &msg)
	if msg.Text != "a-b-c" {
		t.Fatalf("reassembled text across replicas = %q, want %q", msg.Text, "a-b-c")
	}
}

// TestMOSinglePart_LogRecordByteIdentical pins the legacy single-part
// sms-log JSON: no segments / chargingRefs keys appear.
func TestMOSinglePart_LogRecordByteIdentical(t *testing.T) {
	st := newMemState()
	srv := newTestServer(t, st, nil, &fakeCharger{})

	// Same bytes as app_test.go's single-part MO vector ("Hi" → +123).
	payload := []byte{
		0x00, 0x42, 0x00, 0x00, 0x0B,
		0x01, 0x00, 0x03, 0x91, 0x21, 0xF3, 0x00, 0x04, 0x02, 0x48, 0x69,
	}
	if code := postSegment(t, srv, "rec-single", payload); code != http.StatusNoContent {
		t.Fatalf("single-part: status %d, want 204", code)
	}
	rec, ok := st.get(realm, storageSMS, "rec-single")
	if !ok {
		t.Fatal("no sms-log record")
	}
	var msg DeliveredSMS
	if err := json.Unmarshal(rec.Body, &msg); err != nil {
		t.Fatalf("decode: %v", err)
	}
	want, _ := json.Marshal(DeliveredSMS{
		SmsRecordID: "rec-single", Origin: testSUPI, Destination: "+123",
		Text: "Hi", At: msg.At, ChargingRef: msg.ChargingRef,
	})
	if !bytes.Equal(rec.Body, want) {
		t.Fatalf("single-part record JSON changed:\n got %s\nwant %s", rec.Body, want)
	}
	for _, key := range []string{"segments", "chargingRefs"} {
		if strings.Contains(string(rec.Body), key) {
			t.Fatalf("single-part record leaks %q: %s", key, rec.Body)
		}
	}
}

// --- MT segmentation (unsupervised path) ------------------------------

func deliverMT(t *testing.T, srv *httptest.Server, text string) (*http.Response, []byte) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"originMsisdn": "+447700900123", "scAddress": "+12065550100", "text": text})
	resp, err := http.Post(srv.URL+"/ue-contexts/"+testSUPI+"/mt-sms", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST mt-sms: %v", err)
	}
	defer resp.Body.Close()
	buf := new(bytes.Buffer)
	_, _ = buf.ReadFrom(resp.Body)
	return resp, buf.Bytes()
}

// TestMTSegmentation_Unsupervised — without smtx wired, a long text
// goes out as N in-order UDH-tagged segments (fire-and-forget, the
// pre-supervision posture) that reassemble to the original.
func TestMTSegmentation_Unsupervised(t *testing.T) {
	st := newMemState()
	amf := &fakeDeliverer{}
	srv := newTestServer(t, st, amf, nil)

	text := strings.Repeat("s", 320) // 3 GSM-7 segments: 153+153+14
	resp, body := deliverMT(t, srv, text)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("DeliverMT: status %d, want 200 (%s)", resp.StatusCode, body)
	}
	var mtResp MTResponse
	if err := json.Unmarshal(body, &mtResp); err != nil || !mtResp.Delivered || mtResp.Segments != 3 {
		t.Fatalf("response = %s, want delivered with segments=3", body)
	}

	sent := amf.captured()
	if len(sent) != 3 {
		t.Fatalf("%d N1 payloads, want 3", len(sent))
	}
	var joined string
	for i, n1 := range sent {
		cp, err := nassms.DecodeCP(n1)
		if err != nil {
			t.Fatalf("segment %d DecodeCP: %v", i, err)
		}
		rp, err := nassms.DecodeRP(cp.UserData)
		if err != nil {
			t.Fatalf("segment %d DecodeRP: %v", i, err)
		}
		if rp.Reference != byte(0x01+i) {
			t.Fatalf("segment %d RP ref = 0x%02X, want 0x%02X (per-segment RP transaction)", i, rp.Reference, 0x01+i)
		}
		tpdu := rp.UserData
		_, oaBytes := nassms.DecodeAddress(tpdu, 1)
		off := 1 + oaBytes + 2 + 7 // TP-OA + PID + DCS + SCTS
		udl := int(tpdu[off])
		off++
		udh := tpdu[off+1 : off+1+int(tpdu[off])]
		c := nassms.ParseConcat(udh)
		if c == nil || c.Total != 3 || c.Seq != i+1 {
			t.Fatalf("segment %d concat IE = %+v, want %d/3", i, c, i+1)
		}
		part, err := nassms.DecodeUserData("gsm7", udl, udh, tpdu[off+1+len(udh):])
		if err != nil {
			t.Fatalf("segment %d decode: %v", i, err)
		}
		joined += part
	}
	if joined != text {
		t.Fatalf("reassembled MT text differs from original (%d vs %d chars)", len(joined), len(text))
	}
}

// TestMTSegmentation_MidSequenceFailureAborts — a failed send aborts
// the remainder and reports 502 with the failing position.
func TestMTSegmentation_MidSequenceFailureAborts(t *testing.T) {
	st := newMemState()
	amf := &fakeDeliverer{failAfter: 1} // 1st send succeeds, 2nd fails
	srv := newTestServer(t, st, amf, nil)

	resp, body := deliverMT(t, srv, strings.Repeat("s", 320))
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("DeliverMT with failing AMF: status %d, want 502 (%s)", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "segment 2/3") {
		t.Fatalf("502 detail = %s, want failing position 'segment 2/3'", body)
	}
	if got := len(amf.captured()); got != 1 {
		t.Fatalf("%d payloads delivered, want 1 (remainder aborted)", got)
	}
}

// TestMTSinglePart_ResponseByteIdentical pins the legacy single-part
// DeliverMT response body.
func TestMTSinglePart_ResponseByteIdentical(t *testing.T) {
	st := newMemState()
	amf := &fakeDeliverer{}
	srv := newTestServer(t, st, amf, nil)

	resp, body := deliverMT(t, srv, "short one")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("DeliverMT: status %d, want 200", resp.StatusCode)
	}
	if string(body) != "{\"delivered\":true}\n" {
		t.Fatalf("single-part response = %q, want %q", body, "{\"delivered\":true}\n")
	}
	if len(amf.captured()) != 1 {
		t.Fatalf("%d payloads, want 1", len(amf.captured()))
	}
}
