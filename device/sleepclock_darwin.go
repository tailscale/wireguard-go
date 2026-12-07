/* SPDX-License-Identifier: MIT
 *
 * Copyright (c) Tailscale Inc & contributors
 */

package device

import (
	"time"

	"golang.org/x/sys/unix"
)

// sleepClock reads CLOCK_MONOTONIC_RAW (mach_continuous_time), which counts
// the time the system slept (Go's monotonic clock, mach_absolute_time, does
// not) and, unlike CLOCK_MONOTONIC, does not follow the clock being set.
func sleepClock() time.Duration {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_MONOTONIC_RAW, &ts) != nil {
		return 0
	}
	return time.Duration(ts.Nano())
}
