/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/tailscale/wireguard-go/conn/bindtest"
	"github.com/tailscale/wireguard-go/tun/tuntest"
)

// TestNoHandshakeWithoutPrivateKey verifies that a device whose private key was
// removed doesn't send handshakes, neither on request nor from a timer that was
// already pending, and that it sends them again once the key is back.
func TestNoHandshakeWithoutPrivateKey(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sk, err := newPrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		peerKey, err := newPrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		// Nobody reads the other end of the bind, so no handshake is answered.
		bind := bindtest.NewChannelBinds()[0]
		dev := NewDevice(tuntest.NewChannelTUN().TUN(), bind, NewLogger(LogLevelError, ""))
		defer dev.Close()
		if err := dev.SetPrivateKey(sk); err != nil {
			t.Fatal(err)
		}
		if err := dev.Up(); err != nil {
			t.Fatal(err)
		}
		peer, err := dev.NewPeer(peerKey.publicKey())
		if err != nil {
			t.Fatal(err)
		}
		peer.Start()
		peer.endpoint.Lock()
		peer.endpoint.val = bindtest.ChannelEndpoint(1)
		peer.endpoint.Unlock()

		lastSent := func() time.Time {
			peer.handshake.mutex.RLock()
			defer peer.handshake.mutex.RUnlock()
			return peer.handshake.lastSentHandshake
		}

		if err := peer.SendHandshakeInitiation(false); err != nil {
			t.Fatal(err)
		}
		before := lastSent()
		if !before.Equal(time.Now()) {
			t.Fatal("no handshake sent with a private key")
		}
		if !peer.timers.retransmitHandshake.IsPending() {
			t.Fatal("retransmitHandshake not armed")
		}

		if err := dev.SetPrivateKey(NoisePrivateKey{}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * RekeyAttemptTime) // all retries would be over
		synctest.Wait()
		peer.SendHandshakeInitiation(false)
		if got := lastSent(); got.After(before) { // SetPrivateKey itself sets it back
			t.Fatalf("handshake sent %v after the private key was removed", got.Sub(before))
		}

		if err := dev.SetPrivateKey(sk); err != nil {
			t.Fatal(err)
		}
		if err := peer.SendHandshakeInitiation(false); err != nil {
			t.Fatal(err)
		}
		if !lastSent().Equal(time.Now()) {
			t.Fatal("no handshake sent after the private key was set again")
		}
	})
}
