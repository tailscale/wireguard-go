/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 * Copyright (c) Tailscale Inc & contributors
 */

package tun

import (
	"errors"
	"os"
	"syscall"
	"time"
)

// Bounded retry for TUN writes that fail because the kernel's input queue is
// momentarily full.
//
// On darwin, XNU's utun_pkt_input (bsd/net/if_utun.c) returns ENOSPC once the
// pending input chain exceeds net.utun.max_pending_input (512 by default), and
// it returns *before* notifying the RX ring. If the reader is idle at that
// moment nothing ever wakes it again, so the queue can stay wedged until the
// interface is torn down. Retrying the write is what re-arms the notify: the
// next attempt that gets through lets the chain drain. This is the failure
// reported in tailscale/tailscale#20859, where the Network Extension logs
//
//	wg: Failed to write packets to TUN device: write /dev/tun: no space left on device
//
// indefinitely after sleep/wake and tailnet TCP dies while ICMP keeps working.
//
// tun_linux.go already retries the analogous EAGAIN via the runtime poller
// ("poller retry on would block"). darwin writes through os.File, which has no
// such retry, so the loop lives here instead.
//
// The budget is deliberately small: device.RoutineSequentialReceiver calls
// Write on the per-peer receive path, so blocking here stalls that peer. We
// would rather drop a packet and let TCP recover than hold the pipeline.
const (
	writeRetryBudget  = 50 * time.Millisecond
	writeRetryInitial = 200 * time.Microsecond
	writeRetryMax     = 5 * time.Millisecond
)

// isRetryableWriteErr reports whether err is a transient "queue is full right
// now" condition rather than a permanent failure. ENOSPC is the utun pending
// chain limit described above; ENOBUFS and EAGAIN are the equivalent mbuf /
// would-block signals used by other stacks. EINTR is always safe to retry.
func isRetryableWriteErr(err error) bool {
	return errors.Is(err, syscall.ENOSPC) ||
		errors.Is(err, syscall.ENOBUFS) ||
		errors.Is(err, syscall.EAGAIN) ||
		errors.Is(err, syscall.EINTR)
}

// retryWrite calls write until it succeeds, fails permanently, or the retry
// budget is exhausted. done, if non-nil, aborts the backoff when the device is
// closing, in which case retryWrite returns [os.ErrClosed].
//
// write must be safe to call repeatedly with the same packet: a retry
// re-submits the identical buffer, so it must not consume or mutate it.
func retryWrite(done <-chan struct{}, write func() error) error {
	deadline := time.Now().Add(writeRetryBudget)
	backoff := writeRetryInitial
	for {
		err := write()
		if err == nil {
			return nil
		}
		if !isRetryableWriteErr(err) || !time.Now().Before(deadline) {
			return err
		}
		// EINTR carries no queue pressure, so retry immediately without
		// consuming the backoff, matching the BSD Read paths.
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if done != nil {
			select {
			case <-done:
				return os.ErrClosed
			case <-time.After(backoff):
			}
		} else {
			time.Sleep(backoff)
		}
		if backoff < writeRetryMax {
			backoff *= 2
			if backoff > writeRetryMax {
				backoff = writeRetryMax
			}
		}
	}
}
