/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"crypto/cipher"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tailscale/wireguard-go/replay"
)

/* Due to limitations in Go and /x/crypto there is currently
 * no way to ensure that key material is securely ereased in memory.
 *
 * Since this may harm the forward secrecy property,
 * we plan to resolve this issue; whenever Go allows us to do so.
 */

type Keypair struct {
	sendNonce    atomic.Uint64
	send         cipher.AEAD
	receive      cipher.AEAD
	replayFilter replay.Filter
	isInitiator  bool
	// isHybrid is whether the keypair was derived from a hybrid IKhfs+psk2 handshake.
	isHybrid bool
	// created's monotonic reading should count the time the system slept,
	// where the platform supports it (see age).
	created     time.Time
	localIndex  uint32
	remoteIndex uint32

	// off, if non-nil, holds the send counter and the replay window instead of
	// sendNonce and replayFilter, for the whole life of the keypair.
	// It is set before the keypair is published and never changes.
	off OffloadSession
}

// age is the time since the keypair was created. Some systems' monotonic
// clocks count the time the system slept and others' do not, so age returns
// the larger of the monotonic and wall-clock ages. Expiring early only starts
// a new handshake (when the wall clock is set forward, say); expiring late
// leaves a peer that woke sending under keys the other side has dropped.
func (kp *Keypair) age() time.Duration {
	now := time.Now()
	return max(now.Sub(kp.created), now.Round(0).Sub(kp.created.Round(0)))
}

type Keypairs struct {
	sync.RWMutex
	current  *Keypair
	previous *Keypair
	next     atomic.Pointer[Keypair]
}

func (kp *Keypairs) Current() *Keypair {
	kp.RLock()
	defer kp.RUnlock()
	return kp.current
}

func (device *Device) DeleteKeypair(key *Keypair) {
	if key != nil {
		device.indexTable.Delete(key.localIndex)
		if key.off != nil {
			key.off.Revoke()
		}
	}
}
