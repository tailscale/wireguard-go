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
	isHybrid    bool
	created     time.Time
	localIndex  uint32
	remoteIndex uint32
}

// age counts the time the system slept, which Go's monotonic clock does not
// on Linux, Android and Apple systems: a peer that woke would otherwise send
// under keys the other side, awake all along, has already dropped, and wait
// for its 15-second retry. The wall clock counts sleep; setting it forward
// only makes keypairs expire early.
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
	}
}
