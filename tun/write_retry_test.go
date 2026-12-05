/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 * Copyright (c) Tailscale Inc & contributors
 */

package tun

import (
	"errors"
	"io"
	"os"
	"syscall"
	"testing"
	"time"
)

// Regression coverage for tailscale/tailscale#20859: the macOS Network
// Extension logs "Failed to write packets to TUN device: write /dev/tun: no
// space left on device" forever after sleep/wake, and tailnet TCP dies while
// ICMP keeps working. These tests drive the production retryWrite directly with
// scripted write failures, so they run on every GOOS without needing a real
// utun/tun device or root.

func TestIsRetryableWriteErr(t *testing.T) {
	retryable := []error{
		syscall.ENOSPC,
		syscall.ENOBUFS,
		syscall.EAGAIN,
		syscall.EINTR,
		// Wrapped, as os.File does via *fs.PathError.
		&os.PathError{Op: "write", Path: "/dev/tun", Err: syscall.ENOSPC},
	}
	for _, err := range retryable {
		if !isRetryableWriteErr(err) {
			t.Errorf("isRetryableWriteErr(%v) = false, want true", err)
		}
	}

	permanent := []error{
		nil,
		io.ErrClosedPipe,
		os.ErrClosed,
		syscall.EBADF,
		syscall.EIO,
		syscall.EAFNOSUPPORT,
	}
	for _, err := range permanent {
		if isRetryableWriteErr(err) {
			t.Errorf("isRetryableWriteErr(%v) = true, want false", err)
		}
	}
}

// scriptedWrite returns a write func that fails with errs[i] on call i,
// repeating the final entry once the script runs out, plus a call counter.
func scriptedWrite(errs ...error) (func() error, *int) {
	calls := 0
	return func() error {
		i := calls
		calls++
		if i >= len(errs) {
			i = len(errs) - 1
		}
		return errs[i]
	}, &calls
}

func TestRetryWriteRecoversFromTransientENOSPC(t *testing.T) {
	write, calls := scriptedWrite(syscall.ENOSPC, syscall.ENOSPC, syscall.ENOSPC, nil)
	if err := retryWrite(nil, write); err != nil {
		t.Fatalf("retryWrite = %v, want nil once the queue drains", err)
	}
	if *calls != 4 {
		t.Errorf("write calls = %d, want 4 (three ENOSPC then success)", *calls)
	}
}

func TestRetryWriteRecoversFromWrappedENOSPC(t *testing.T) {
	// os.File wraps syscall errors in *fs.PathError; the retry must see through it.
	wrapped := &os.PathError{Op: "write", Path: "/dev/tun", Err: syscall.ENOSPC}
	write, calls := scriptedWrite(wrapped, nil)
	if err := retryWrite(nil, write); err != nil {
		t.Fatalf("retryWrite = %v, want nil", err)
	}
	if *calls != 2 {
		t.Errorf("write calls = %d, want 2", *calls)
	}
}

func TestRetryWriteGivesUpWithinBudget(t *testing.T) {
	// Permanent stall: the queue never drains, exactly the #20859 signature.
	write, calls := scriptedWrite(syscall.ENOSPC)
	start := time.Now()
	err := retryWrite(nil, write)
	elapsed := time.Since(start)

	if !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("retryWrite = %v, want ENOSPC", err)
	}
	// Allow generous slack for scheduler noise on loaded CI machines; the
	// point is that it is bounded, not that it hits the budget exactly.
	if elapsed > writeRetryBudget*10 {
		t.Errorf("retry took %v, want bounded near %v", elapsed, writeRetryBudget)
	}
	if *calls < 2 {
		t.Errorf("write calls = %d, want at least one retry", *calls)
	}
}

func TestRetryWriteDoesNotRetryPermanentErrors(t *testing.T) {
	for _, err := range []error{syscall.EBADF, syscall.EIO, io.ErrClosedPipe, os.ErrClosed} {
		write, calls := scriptedWrite(err)
		got := retryWrite(nil, write)
		if !errors.Is(got, err) {
			t.Errorf("retryWrite = %v, want %v", got, err)
		}
		if *calls != 1 {
			t.Errorf("write calls for %v = %d, want 1 (no retry)", err, *calls)
		}
	}
}

func TestRetryWriteAbortsOnClose(t *testing.T) {
	done := make(chan struct{})
	close(done)
	write, _ := scriptedWrite(syscall.ENOSPC)
	if err := retryWrite(done, write); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("retryWrite = %v, want os.ErrClosed once device is closing", err)
	}
}

func TestRetryWriteAbortsOnCloseMidBackoff(t *testing.T) {
	done := make(chan struct{})
	write, _ := scriptedWrite(syscall.ENOSPC)
	// Close while the first backoff sleep is in flight. writeRetryInitial is
	// 200µs, so 1ms lands inside the retry loop but before the budget expires.
	time.AfterFunc(time.Millisecond, func() { close(done) })
	start := time.Now()
	err := retryWrite(done, write)
	if !errors.Is(err, os.ErrClosed) {
		t.Fatalf("retryWrite = %v, want os.ErrClosed", err)
	}
	if elapsed := time.Since(start); elapsed > writeRetryBudget {
		t.Errorf("abort took %v, want prompt (< %v)", elapsed, writeRetryBudget)
	}
}

func TestRetryWriteEINTRDoesNotConsumeBackoff(t *testing.T) {
	errs := make([]error, 200)
	for i := range errs {
		errs[i] = syscall.EINTR
	}
	errs = append(errs, nil)
	write, calls := scriptedWrite(errs...)
	start := time.Now()
	if err := retryWrite(nil, write); err != nil {
		t.Fatalf("retryWrite = %v, want nil", err)
	}
	if *calls != 201 {
		t.Errorf("write calls = %d, want 201", *calls)
	}
	// 200 immediate retries must not be paced by the backoff timer.
	if elapsed := time.Since(start); elapsed > writeRetryBudget {
		t.Errorf("200 EINTR retries took %v, want well under %v", elapsed, writeRetryBudget)
	}
}

func TestRetryWriteSuccessDoesNotRetry(t *testing.T) {
	write, calls := scriptedWrite(nil)
	if err := retryWrite(nil, write); err != nil {
		t.Fatalf("retryWrite = %v, want nil", err)
	}
	if *calls != 1 {
		t.Errorf("write calls = %d, want 1", *calls)
	}
}

func TestRetryWriteBackoffIsExponentialAndCapped(t *testing.T) {
	// Observe the gaps between attempts: they must grow, then stop growing at
	// writeRetryMax rather than increasing without bound.
	var times []time.Time
	write := func() error {
		times = append(times, time.Now())
		return syscall.ENOSPC
	}
	retryWrite(nil, write)
	if len(times) < 5 {
		t.Fatalf("only %d attempts, want enough to observe backoff growth", len(times))
	}
	var gaps []time.Duration
	for i := 1; i < len(times); i++ {
		gaps = append(gaps, times[i].Sub(times[i-1]))
	}
	// Early gap must be shorter than a later one (growth), and no gap may
	// wildly exceed the cap.
	if gaps[0] >= gaps[len(gaps)-1] {
		t.Errorf("backoff did not grow: first=%v last=%v", gaps[0], gaps[len(gaps)-1])
	}
	for i, g := range gaps {
		if g > writeRetryMax*10 {
			t.Errorf("gap %d = %v, exceeds cap %v by too much", i, g, writeRetryMax)
		}
	}
}
