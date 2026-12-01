// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package n4

import (
	"context"
	"strings"
	"testing"
	"time"
)

// TestStart_FailedAssociationIsRetryable — a Start whose PFCP
// association never completes (the UPF is not up yet) must roll the
// client back to not-started, so the lifecycle manager's retry can
// call Start again instead of dying on "Start called twice".
func TestStart_FailedAssociationIsRetryable(t *testing.T) {
	c, err := New(Config{
		UPFAddr:            "127.0.0.1:9", // discard port: nothing answers
		NodeID:             "127.0.0.1",
		RetransmitInterval: 20 * time.Millisecond,
		MaxRetries:         1,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for attempt := 1; attempt <= 3; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		err := c.Start(ctx)
		cancel()
		if err == nil {
			t.Fatalf("attempt %d: Start succeeded against a dead UPF", attempt)
		}
		if strings.Contains(err.Error(), "Start called twice") {
			t.Fatalf("attempt %d: client not rolled back after a failed Start: %v", attempt, err)
		}
	}
	if err := c.Stop(context.Background()); err != nil {
		t.Fatalf("Stop after rolled-back Start: %v", err)
	}
}
