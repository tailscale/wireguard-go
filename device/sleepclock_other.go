//go:build !linux && !darwin

/* SPDX-License-Identifier: MIT
 *
 * Copyright (c) Tailscale Inc & contributors
 */

package device

import "time"

// sleepClock is 0 here, which leaves the age on Go's monotonic clock: it
// counts sleep on Windows, not on the BSDs (not covered yet).
func sleepClock() time.Duration { return 0 }
