/* SPDX-License-Identifier: MIT
 *
 * Copyright (c) Tailscale Inc & contributors
 */

package device

import (
	"runtime"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// Offload lets an external data plane send and receive transport packets. All
// methods are leaves: they must not call back into [Device].
type Offload interface {
	// Gen returns the current policy generation, or 0: do not learn now. It must
	// be sampled before the first policy read of a decision that is passed to
	// [OffloadPeer.LearnOut] or [OffloadPeer.LearnIn].
	Gen() uint64
	// Bump drops everything learned so far. Call it after storing a new policy.
	Bump()
	// NewPeer is called by [Peer.Start]. nil means the peer is not offloaded.
	// notify is called on a separate goroutine.
	NewPeer(pk NoisePublicKey, notify func(OffloadEvent)) OffloadPeer
}

// OffloadPeer is the offloaded side of one started [Peer].
type OffloadPeer interface {
	// State returns the shared state. The memory is valid only while the
	// OffloadPeer is reachable: whoever dereferences it calls
	// [runtime.KeepAlive] on the OffloadPeer after the last access, and never
	// stores the pointer. Only the accessors in this file call it.
	State() *OffloadPeerState
	// Now returns the clock of State in nanoseconds. It is monotonic and should
	// count the time the system slept, see [Keypair.age].
	Now() uint64
	// NewSession hands the keys of a new, still inactive [Keypair] to the data
	// plane. nil means the Keypair uses its inline nonce and replay filter.
	NewSession(send, recv *[chacha20poly1305.KeySize]byte, localIndex, remoteIndex uint32, initiator bool) OffloadSession
	// RevokeSessions revokes all sessions. The peer stays usable for later ones.
	RevokeSessions()
	// LearnOut reports that pkt, a complete IP packet read from the TUN, was
	// accepted unmodified for this peer under generation gen.
	LearnOut(gen uint64, pkt []byte)
	// LearnIn is LearnOut for a packet received from this peer.
	LearnIn(gen uint64, pkt []byte)
	// Stop permanently revokes all sessions and refuses new ones. It also drops
	// notify, so that the peer can be collected.
	Stop()
}

// OffloadSession is the offloaded side of one [Keypair].
type OffloadSession interface {
	// Nonce returns the send counter shared with the data plane. The pointer
	// rule of [OffloadPeer.State] applies.
	Nonce() *atomic.Uint64
	// Accept checks and marks counter in the one replay window of the session.
	// It works after Revoke too.
	Accept(counter uint64) bool
	// Activate makes this the session the data plane sends with.
	Activate()
	// Revoke ends all use of the keys by the data plane.
	Revoke()
}

// OffloadPeerState is memory shared with the data plane, which may be written in
// another language. So its layout must not change without the data plane's.
type OffloadPeerState struct {
	TxUnansweredSince atomic.Uint64 // time of the oldest unanswered data sent, 0 = none
	RxUnackedSince    atomic.Uint64 // time of the oldest data received that we did not answer yet, 0 = none
	HSArmed           atomic.Uint32 // 1: the newHandshake timer is (being) armed
	KAArmed           atomic.Uint32 // 1: the sendKeepalive timer is (being) armed
	TxHold            atomic.Uint32 // 1: the data plane must not send for this peer
	_                 atomic.Uint32
	TxBytes           atomic.Uint64 // the data plane adds, we swap to 0
	RxBytes           atomic.Uint64 // same
	RxReplays         atomic.Uint64 // same
	_                 atomic.Uint64
}

// OffloadEvent is a request of the data plane to a [Peer].
type OffloadEvent uint32

const (
	OffloadArmHandshake OffloadEvent = 1 // data was sent, arm the newHandshake timer
	OffloadArmKeepalive OffloadEvent = 2 // data was received, arm the sendKeepalive timer
	OffloadRekeyTX      OffloadEvent = 3 // sending with an old session
	OffloadRekeyRX      OffloadEvent = 4 // receiving with an old session
)

// WithOffload sets the external data plane. nil, the default, means none.
func WithOffload(o Offload) Option {
	return optionFunc(func(config *config) {
		config.offload = o
	})
}

// offloadGen returns the generation for [Offload.Gen], 0 without an [Offload].
func (device *Device) offloadGen() uint64 {
	if o := device.config.offload; o != nil {
		return o.Gen()
	}
	return 0
}

// offloadBump drops all learned flows. It must be called after storing a policy
// that decides about packets. It is a leaf, so any lock may be held.
func (device *Device) offloadBump() {
	if o := device.config.offload; o != nil {
		o.Bump()
	}
}

// loadOffload returns the offloaded side of the peer, or nil if it has none.
func (peer *Peer) loadOffload() OffloadPeer {
	if o := peer.offload.Load(); o != nil {
		return *o
	}
	return nil
}

// startOffload is called by [Peer.Start]. The new OffloadPeer comes with a fresh
// [OffloadPeerState], so all flags start at 0.
func (peer *Peer) startOffload() {
	if peer.device.config.offload == nil {
		return
	}
	if o := peer.device.config.offload.NewPeer(peer.handshake.remoteStatic, peer.handleOffloadEvent); o != nil {
		peer.offload.Store(&o)
	} else {
		peer.offload.Store(nil)
	}
}

// stopOffload is called by [Peer.Stop]. When it returns, the data plane neither
// sends nor receives for the peer. A handshake worker that is still in
// [Peer.BeginSymmetricSession] gets nil from NewSession or a session that is
// refused by Activate.
func (peer *Peer) stopOffload() {
	if o := peer.loadOffload(); o != nil {
		o.Stop()
		peer.foldOffload()
	}
}

// handleOffloadEvent does what the data plane asks for. It runs on a goroutine
// of the data plane.
func (peer *Peer) handleOffloadEvent(e OffloadEvent) {
	switch e {
	case OffloadArmHandshake:
		peer.timers.newHandshake.Mod(newHandshakeDelay())
	case OffloadArmKeepalive:
		peer.timers.sendKeepalive.Mod(KeepaliveTimeout)
	case OffloadRekeyTX:
		if peer.timersActive() {
			peer.keepKeyFreshSending()
		}
	case OffloadRekeyRX:
		if peer.timersActive() {
			peer.keepKeyFreshReceiving()
		}
	}
}

// offloadKeypair hands the keys of a new keypair to the data plane. If that is
// not possible, the keypair uses its inline state. This is decided once: a
// counter that moved between the two could use a nonce twice.
func (peer *Peer) offloadKeypair(keypair *Keypair, send, recv *[chacha20poly1305.KeySize]byte, isInitiator bool) {
	if o := peer.loadOffload(); o != nil {
		keypair.off = o.NewSession(send, recv, peer.handshake.localIndex, peer.handshake.remoteIndex, isInitiator)
	}
}

// activateKeypairLocked is called when keypair became [Keypairs.current]. Until
// then a responder's data plane does not send with it, because the initiator may
// not have the key. peer.keypairs must be locked.
func (peer *Peer) activateKeypairLocked(keypair *Keypair) {
	if keypair.off != nil {
		keypair.off.Activate()
	} else if o := peer.loadOffload(); o != nil {
		o.RevokeSessions() // the data plane must not go on with the previous one
	}
}

// The following methods of Keypair are the only users of the send counter and
// the replay window. They choose between the inline and the offloaded one. The
// KeepAlive covers the memory of Nonce: keypair.off never changes.

func (keypair *Keypair) loadNonce() uint64 {
	if keypair.off == nil {
		return keypair.sendNonce.Load()
	}
	n := keypair.off.Nonce().Load()
	runtime.KeepAlive(keypair)
	return n
}

// takeNonce returns an unused nonce. If it is not below RejectAfterMessages it
// must not be used and the caller must call expireNonce, which prevents that the
// counter wraps.
func (keypair *Keypair) takeNonce() uint64 {
	if keypair.off == nil {
		return keypair.sendNonce.Add(1) - 1
	}
	n := keypair.off.Nonce().Add(1) - 1
	runtime.KeepAlive(keypair)
	return n
}

// expireNonce ends sending with the keypair.
func (keypair *Keypair) expireNonce() {
	if keypair.off == nil {
		keypair.sendNonce.Store(RejectAfterMessages)
		return
	}
	keypair.off.Nonce().Store(RejectAfterMessages)
	runtime.KeepAlive(keypair)
}

// validateCounter checks and marks counter in the replay window.
func (keypair *Keypair) validateCounter(counter uint64) bool {
	if keypair.off == nil {
		return keypair.replayFilter.ValidateCounter(counter, RejectAfterMessages)
	}
	return keypair.off.Accept(counter)
}

// writeTUNLearn is [Peer.writeTUN]. In addition it reports the packets that the
// TUN accepted unmodified under the generation flowGen, if that is not 0.
func (peer *Peer) writeTUNLearn(bufs [][]byte, offset int, flowGen uint64, gens []uint64) error {
	w := peer.device.tun.verdict
	o := peer.loadOffload()
	if flowGen == 0 || w == nil || o == nil {
		_, err := peer.writeTUN(bufs, offset)
		return err
	}
	gens = gens[:len(bufs)]
	n, err := w.WriteToVerdict(int(peer.flowID), bufs, offset, gens)
	if err != nil {
		return err
	}
	for i := range n {
		// AllowedPeerSourceIP was asked under flowGen, the TUN's filter under
		// gens[i]. Only if both are the same, one generation covers the decision.
		if gens[i] == flowGen {
			o.LearnIn(flowGen, bufs[i][offset:])
		}
	}
	return nil
}

// The following methods of Peer are the only users of [OffloadPeer.State]. With
// an offloaded peer the timers newHandshake and sendKeepalive are evaluated
// lazily: *Since says since when something is due, and *Armed that the
// timer runs. The timers are never deleted except by timersStop, because only
// their expiry clears *Armed. To cancel is to set *Since to 0.
//
// The note* methods return false if the peer is not offloaded and the caller has
// to act on the timers itself.

// noteDataSent notes that data was sent that the remote has to answer.
func (peer *Peer) noteDataSent() bool {
	o := peer.loadOffload()
	if o == nil {
		return false
	}
	st := o.State()
	if st.TxUnansweredSince.Load() == 0 && st.TxUnansweredSince.CompareAndSwap(0, o.Now()) &&
		st.HSArmed.Swap(1) == 0 {
		peer.timers.newHandshake.Mod(newHandshakeDelay())
	}
	runtime.KeepAlive(o)
	return true
}

// noteDataReceived notes that data was received that we have to answer.
func (peer *Peer) noteDataReceived() bool {
	o := peer.loadOffload()
	if o == nil {
		return false
	}
	st := o.State()
	if st.RxUnackedSince.Load() == 0 && st.RxUnackedSince.CompareAndSwap(0, o.Now()) &&
		st.KAArmed.Swap(1) == 0 {
		peer.timers.sendKeepalive.Mod(KeepaliveTimeout)
	}
	runtime.KeepAlive(o)
	return true
}

// noteAnySent notes that everything received so far is answered.
func (peer *Peer) noteAnySent() bool {
	o := peer.loadOffload()
	if o == nil {
		return false
	}
	if st := o.State(); st.RxUnackedSince.Load() != 0 {
		st.RxUnackedSince.Store(0)
	}
	runtime.KeepAlive(o)
	return true
}

// noteAnyReceived notes that everything sent so far is answered.
func (peer *Peer) noteAnyReceived() bool {
	o := peer.loadOffload()
	if o == nil {
		return false
	}
	if st := o.State(); st.TxUnansweredSince.Load() != 0 {
		st.TxUnansweredSince.Store(0)
	}
	runtime.KeepAlive(o)
	return true
}

// expireOffloadTimer is called when the timer that e arms has fired. It reports
// whether its action is due. If it is not due yet, the timer is armed again.
//
// No event is lost: whoever sets *Since swaps *Armed afterwards, and here *Armed
// is cleared before *Since is read. So either they see 0 and arm the timer, or
// we see *Since.
func (peer *Peer) expireOffloadTimer(e OffloadEvent) (due bool) {
	o := peer.loadOffload()
	if o == nil {
		return true
	}
	defer runtime.KeepAlive(o)
	st := o.State()
	timer, armed, since, limit := peer.timers.newHandshake, &st.HSArmed, &st.TxUnansweredSince, KeepaliveTimeout+RekeyTimeout
	if e == OffloadArmKeepalive {
		timer, armed, since, limit = peer.timers.sendKeepalive, &st.KAArmed, &st.RxUnackedSince, KeepaliveTimeout
	}
	armed.Store(0)
	t := since.Load()
	if t == 0 {
		return false
	}
	if age := time.Duration(o.Now() - t); age < limit {
		if armed.Swap(1) == 0 {
			timer.Mod(limit - age)
		}
		return false
	}
	// If this fails, the last packet was answered just now.
	return since.CompareAndSwap(t, 0)
}

// rearmOffloadTimers is called by [Peer.Start] after isRunning was set. Before,
// [Timer.Mod] did nothing, but *Armed may already be 1.
func (peer *Peer) rearmOffloadTimers() {
	o := peer.loadOffload()
	if o == nil {
		return
	}
	st := o.State()
	if st.HSArmed.Load() != 0 {
		peer.timers.newHandshake.Mod(newHandshakeDelay())
	}
	if st.KAArmed.Load() != 0 {
		peer.timers.sendKeepalive.Mod(KeepaliveTimeout)
	}
	runtime.KeepAlive(o)
}

// userSendArmed reports whether the next transport packet that Go sends shall
// start a handshake, see [Device.ScheduleHandshakeOnUserSend]. With an offloaded
// peer the flag is TxHold, so that the data plane leaves that packet to Go.
func (peer *Peer) userSendArmed() bool {
	o := peer.loadOffload()
	if o == nil {
		return peer.handshakeOnUserSend.Load()
	}
	armed := o.State().TxHold.Load() != 0
	runtime.KeepAlive(o)
	return armed
}

func (peer *Peer) setUserSendArmed(armed bool) {
	o := peer.loadOffload()
	if o == nil {
		peer.handshakeOnUserSend.Store(armed)
		return
	}
	var hold uint32
	if armed {
		hold = 1
	}
	o.State().TxHold.Store(hold)
	runtime.KeepAlive(o)
}

// foldOffload adds the data plane's counters to those of the peer. All readers
// of the peer's counters call it first.
func (peer *Peer) foldOffload() {
	o := peer.loadOffload()
	if o == nil {
		return
	}
	st := o.State()
	peer.txBytes.Add(st.TxBytes.Swap(0))
	peer.rxBytes.Add(st.RxBytes.Swap(0))
	if n := st.RxReplays.Swap(0); n != 0 {
		peer.device.config.metrics.MessageTransportRXDroppedReplay.Add(int64(n))
	}
	runtime.KeepAlive(o)
}
