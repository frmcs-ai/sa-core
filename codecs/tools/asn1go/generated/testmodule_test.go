// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
package testgen

import (
	"bytes"
	"testing"

	"github.com/makemytechnology/asn1go/pkg/runtime"
)

func TestItemRoundTrip(t *testing.T) {
	data := []byte{0xde, 0xad, 0xbe, 0xef}
	orig := &Item{
		Id:       ItemID(42),
		Name:     ItemName("widget"),
		Priority: PriorityHigh,
		Data:     data,
	}
	enc, err := orig.MarshalAPER()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got Item
	if err := got.UnmarshalAPER(enc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Id != orig.Id || got.Priority != orig.Priority {
		t.Errorf("basic mismatch: %+v vs %+v", got, *orig)
	}
	if !bytes.Equal(got.Data, orig.Data) {
		t.Errorf("Data: got %x want %x", got.Data, orig.Data)
	}
}

func TestItemIDBounds(t *testing.T) {
	id := ItemID(12345)
	enc, err := id.MarshalAPER()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if len(enc) != 2 {
		t.Errorf("expected 2 bytes for 0..65535, got %d: %x", len(enc), enc)
	}
	var got ItemID
	if err := got.UnmarshalAPER(enc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got != id {
		t.Errorf("got %d want %d", got, id)
	}
}

func TestRuntimePrimitive(t *testing.T) {
	for _, v := range []int64{0, 1, 127, 128, 255, 256, 65535} {
		w := runtime.NewWriter(true)
		if err := w.PutConstrainedWhole(v, 0, 65535); err != nil {
			t.Fatalf("put %d: %v", v, err)
		}
		r := runtime.NewReader(w.Bytes(), true)
		got, err := r.GetConstrainedWhole(0, 65535)
		if err != nil {
			t.Fatalf("get %d: %v", v, err)
		}
		if got != v {
			t.Errorf("got %d want %d", got, v)
		}
	}
}
