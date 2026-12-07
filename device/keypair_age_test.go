/* SPDX-License-Identifier: MIT
 *
 * Copyright (c) Tailscale Inc & contributors
 */

package device

import (
	"testing"
	"time"
)

func TestKeypairAge(t *testing.T) {
	const m = time.Minute
	tests := []struct {
		name                    string
		mono, wall, sleep, want time.Duration
		readsSleep              bool
	}{
		{"nothing happened", 1 * m, 1 * m, 1 * m, 1 * m, false},
		{"slept", 1 * m, 4 * m, 4 * m, 4 * m, true},
		{"clock set forward", 1 * m, 11 * m, 1 * m, 1 * m, true},
		{"clock set back", 1 * m, -9 * m, 1 * m, 1 * m, false},
	}
	for _, tt := range tests {
		read := false
		got := keypairAge(tt.mono, tt.wall, func() time.Duration { read = true; return tt.sleep })
		if got != tt.want || read != tt.readsSleep {
			t.Errorf("%s: age %v, read the sleep clock %v; want %v, %v", tt.name, got, read, tt.want, tt.readsSleep)
		}
	}
}
