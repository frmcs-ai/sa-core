// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package startup

import (
	"context"
	"errors"
	"testing"
	"time"
)

var errPeerDown = errors.New("connection refused")

func TestRetryStart_FirstAttemptSucceeds(t *testing.T) {
	calls := 0
	err := RetryStart(context.Background(), "t", func(context.Context) error {
		calls++
		return nil
	}, time.Hour, time.Hour, nil)
	if err != nil {
		t.Fatalf("RetryStart: %v", err)
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want 1", calls)
	}
}

func TestRetryStart_FailThenSucceed(t *testing.T) {
	calls := 0
	err := RetryStart(context.Background(), "t", func(context.Context) error {
		calls++
		if calls < 3 {
			return errPeerDown
		}
		return nil
	}, time.Millisecond, time.Minute, nil)
	if err != nil {
		t.Fatalf("RetryStart: %v", err)
	}
	if calls != 3 {
		t.Fatalf("calls = %d, want 3", calls)
	}
}

func TestRetryStart_DeadlineExpiresWrapsLastErr(t *testing.T) {
	err := RetryStart(context.Background(), "t", func(context.Context) error {
		return errPeerDown
	}, time.Millisecond, 20*time.Millisecond, nil)
	if err == nil {
		t.Fatal("RetryStart: want error after deadline")
	}
	if !errors.Is(err, errPeerDown) {
		t.Fatalf("err = %v, want wrapped %v", err, errPeerDown)
	}
}

func TestRetryStart_CtxCanceledDuringSleep(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(10*time.Millisecond, cancel)
	start := time.Now()
	err := RetryStart(ctx, "t", func(context.Context) error {
		return errPeerDown
	}, time.Hour, time.Hour, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("returned after %v — cancel did not interrupt the sleep", elapsed)
	}
}

func TestRetryStart_CtxAlreadyCanceledNoRetry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	calls := 0
	err := RetryStart(ctx, "t", func(context.Context) error {
		calls++
		return errPeerDown
	}, time.Hour, time.Hour, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want 1 (no retry once ctx is dead)", calls)
	}
}
