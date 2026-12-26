/* SPDX-License-Identifier: MIT
 *
 * Copyright (c) Tailscale Inc & contributors
 */

package device

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"expvar"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/conn/bindtest"
	"github.com/tailscale/wireguard-go/replay"
	"github.com/tailscale/wireguard-go/tun"
	"github.com/tailscale/wireguard-go/tun/tuntest"
)

// testOptions returns opts for the devices of all tests in this package. With
// WG_TEST_OFFLOAD=1 it adds a fake data plane that holds the sessions but moves
// no packets, so that every test can run with offload too.
func testOptions(opts ...Option) []Option {
	if os.Getenv("WG_TEST_OFFLOAD") == "1" {
		opts = append([]Option{WithOffload(newFakeOffload())}, opts...)
	}
	return opts
}

// fakeOffload is a model of an external data plane.
type fakeOffload struct {
	gen   atomic.Uint64
	bumps atomic.Int64

	mu    sync.Mutex
	peers []*fakeOffloadPeer
}

func newFakeOffload() *fakeOffload {
	f := new(fakeOffload)
	f.gen.Store(1)
	return f
}

func (f *fakeOffload) Gen() uint64 { return f.gen.Load() }
func (f *fakeOffload) Bump()       { f.gen.Add(1); f.bumps.Add(1) }
func (f *fakeOffload) NewPeer(pk NoisePublicKey, notify func(OffloadEvent)) OffloadPeer {
	p := &fakeOffloadPeer{f: f, pk: pk, notify: notify}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.peers = append(f.peers, p)
	return p
}

// peer returns the last started peer.
func (f *fakeOffload) peer() *fakeOffloadPeer {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.peers[len(f.peers)-1]
}

type learned struct {
	gen uint64
	pkt string
}

type fakeOffloadPeer struct {
	f     *fakeOffload
	pk    NoisePublicKey
	state OffloadPeerState

	mu          sync.Mutex
	notify      func(OffloadEvent)
	stopped     bool
	refuse      bool // NewSession returns nil
	sessions    []*fakeOffloadSession
	current     *fakeOffloadSession
	out, in     []learned
	lastRekeyTX uint64
	lastRekeyRX uint64
}

func (p *fakeOffloadPeer) State() *OffloadPeerState { return &p.state }
func (p *fakeOffloadPeer) Now() uint64              { return uint64(time.Now().UnixNano()) }

func (p *fakeOffloadPeer) NewSession(send, recv *[chacha20poly1305.KeySize]byte, localIndex, remoteIndex uint32, initiator bool) OffloadSession {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped || p.refuse {
		return nil
	}
	s := &fakeOffloadSession{p: p, local: localIndex, remote: remoteIndex, initiator: initiator, created: p.Now()}
	s.send, _ = chacha20poly1305.New(send[:])
	s.recv, _ = chacha20poly1305.New(recv[:])
	p.sessions = append(p.sessions, s)
	return s
}

func (p *fakeOffloadPeer) RevokeSessions() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range p.sessions {
		s.revokeLocked()
	}
}

func (p *fakeOffloadPeer) learn(l *[]learned, gen uint64, pkt []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if gen != 0 && gen == p.f.gen.Load() && !p.stopped {
		*l = append(*l, learned{gen, string(pkt)})
	}
}

func (p *fakeOffloadPeer) LearnOut(gen uint64, pkt []byte) { p.learn(&p.out, gen, pkt) }
func (p *fakeOffloadPeer) LearnIn(gen uint64, pkt []byte)  { p.learn(&p.in, gen, pkt) }

func (p *fakeOffloadPeer) Stop() {
	p.RevokeSessions()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stopped = true
	p.notify = nil
	for _, s := range p.sessions {
		s.revokeLocked() // one may have come in between
	}
}

func (p *fakeOffloadPeer) event(e OffloadEvent) {
	if f := p.notify; f != nil {
		go f(e)
	}
}

type fakeOffloadSession struct {
	p             *fakeOffloadPeer
	nonce         atomic.Uint64
	filter        replay.Filter // p.mu
	local, remote uint32
	initiator     bool
	created       uint64
	send, recv    interface {
		Seal(dst, nonce, plaintext, additionalData []byte) []byte
		Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
	}
	active, revoked bool // p.mu
}

func (s *fakeOffloadSession) Nonce() *atomic.Uint64 { return &s.nonce }

func (s *fakeOffloadSession) Accept(counter uint64) bool {
	s.p.mu.Lock()
	defer s.p.mu.Unlock()
	return s.filter.ValidateCounter(counter, RejectAfterMessages)
}

func (s *fakeOffloadSession) Activate() {
	s.p.mu.Lock()
	defer s.p.mu.Unlock()
	if s.revoked || s.p.stopped || s.nonce.Load() >= RejectAfterMessages {
		return
	}
	s.active = true
	s.p.current = s
}

func (s *fakeOffloadSession) Revoke() {
	s.p.mu.Lock()
	defer s.p.mu.Unlock()
	s.revokeLocked()
}

func (s *fakeOffloadSession) revokeLocked() {
	s.revoked, s.active = true, false
	if s.p.current == s {
		s.p.current = nil
	}
}

// take is Rust's way to take a nonce: it refuses instead of counting on.
func (s *fakeOffloadSession) take() (uint64, bool) {
	for {
		n := s.nonce.Load()
		if n >= RejectAfterMessages {
			return 0, false
		}
		if s.nonce.CompareAndSwap(n, n+1) {
			return n, true
		}
	}
}

// fastSend seals pkt like the data plane and passes the datagram to send. It
// returns false if the packet has to go through Go.
func (p *fakeOffloadPeer) fastSend(pkt []byte, send func([]byte)) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	s, now := p.current, p.Now()
	if s == nil || p.stopped || p.state.TxHold.Load() != 0 || time.Duration(now-s.created) >= RejectAfterTime-time.Second {
		return false
	}
	n, ok := s.take()
	if !ok {
		return false
	}
	padded := append([]byte(nil), pkt...)
	for len(padded)%PaddingMultiple != 0 {
		padded = append(padded, 0)
	}
	b := make([]byte, MessageTransportHeaderSize)
	binary.LittleEndian.PutUint32(b, MessageTransportType)
	binary.LittleEndian.PutUint32(b[4:], s.remote)
	binary.LittleEndian.PutUint64(b[8:], n)
	b = s.send.Seal(b, append([]byte{0, 0, 0, 0}, b[8:16]...), padded, nil)

	// The bookkeeping that the data plane has to do for the timers.
	p.state.RxUnackedSince.Store(0)
	if p.state.TxUnansweredSince.CompareAndSwap(0, now) && p.state.HSArmed.Swap(1) == 0 {
		p.event(OffloadArmHandshake)
	}
	if s.initiator && time.Duration(now-s.created) > RekeyAfterTime && time.Duration(now-p.lastRekeyTX) >= time.Second {
		p.lastRekeyTX = now
		p.event(OffloadRekeyTX)
	}
	p.state.TxBytes.Add(uint64(len(padded) + 40))
	send(b)
	return true
}

// fastRecv handles the datagram b like the data plane. It returns false if the
// untouched datagram has to go to Go.
func (p *fakeOffloadPeer) fastRecv(b []byte) (pkt []byte, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(b) < MessageTransportSize || binary.LittleEndian.Uint32(b) != MessageTransportType {
		return nil, false
	}
	now := p.Now()
	for _, s := range p.sessions {
		if s.local != binary.LittleEndian.Uint32(b[4:]) || !s.active || time.Duration(now-s.created) >= RejectAfterTime-time.Second {
			continue
		}
		pkt, err := s.recv.Open(nil, append([]byte{0, 0, 0, 0}, b[8:16]...), b[16:], nil)
		if err != nil {
			return nil, true
		}
		if !s.filter.ValidateCounter(binary.LittleEndian.Uint64(b[8:]), RejectAfterMessages) {
			p.state.RxReplays.Add(1)
			return nil, true
		}
		p.state.TxUnansweredSince.Store(0)
		p.state.RxBytes.Add(uint64(len(pkt) + 32))
		if len(pkt) != 0 {
			if p.state.RxUnackedSince.CompareAndSwap(0, now) && p.state.KAArmed.Swap(1) == 0 {
				p.event(OffloadArmKeepalive)
			}
		}
		if s.initiator && s == p.current && time.Duration(now-s.created) > RejectAfterTime-KeepaliveTimeout-RekeyTimeout &&
			time.Duration(now-p.lastRekeyRX) >= time.Second {
			p.lastRekeyRX = now
			p.event(OffloadRekeyRX)
		}
		return pkt, true
	}
	return nil, false
}

// tapBind counts and filters the datagrams of a device.
type tapBind struct {
	conn.Bind
	drop atomic.Bool                       // of both directions
	recv atomic.Pointer[func([]byte) bool] // true: consumed

	mu   sync.Mutex
	sent map[string]int
}

func msgKind(b []byte) string {
	switch t := binary.LittleEndian.Uint32(b); {
	case t == MessageTransportType && len(b) == MessageKeepaliveSize:
		return "keepalive"
	case t == MessageTransportType:
		return "data"
	case t == MessageInitiationType:
		return "initiation"
	case t == MessageResponseType:
		return "response"
	}
	return "other"
}

func (b *tapBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, port, err := b.Bind.Open(port)
	for i, fn := range fns {
		fns[i] = func(slab []byte, packets []conn.ReceivedPacket) (int, error) {
			for {
				n, err := fn(slab, packets)
				if err == nil && n == 1 {
					f := b.recv.Load()
					if b.drop.Load() || f != nil && (*f)(packets[0].Bytes(slab)) {
						continue
					}
				}
				return n, err
			}
		}
	}
	return fns, port, err
}

func (b *tapBind) note(pkt []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sent[msgKind(pkt)]++
}

func (b *tapBind) Send(bufs [][]byte, ep conn.Endpoint, offset int) error {
	for _, buf := range bufs {
		b.note(buf[offset:])
	}
	if b.drop.Load() {
		return nil
	}
	return b.Bind.Send(bufs, ep, offset)
}

func (b *tapBind) countOf(kind string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sent[kind]
}

// counts returns the numbers of datagrams sent since the last call.
func (b *tapBind) counts() map[string]int {
	b.mu.Lock()
	defer b.mu.Unlock()
	m := b.sent
	b.sent = make(map[string]int)
	return m
}

// offloadPair is two connected devices. Only the first one has a data plane. It
// has to be created in a synctest bubble.
type offloadPair struct {
	t     *testing.T
	f     *fakeOffload
	dev   [2]*Device
	peer  [2]*Peer
	bind  [2]*tapBind
	ip    [2]netip.Addr
	got   [2]atomic.Int64 // data packets that reached the TUN or fastRecv
	ep    conn.Endpoint   // of the second device
	fast  atomic.Bool     // use the data plane
	stats *expvar.Int     // replays of the first device
}

func newOffloadPair(t *testing.T) *offloadPair {
	t.Helper()
	p := &offloadPair{t: t, f: newFakeOffload(), stats: new(expvar.Int)}
	binds := bindtest.NewChannelBinds()
	var sk [2]NoisePrivateKey
	for i := range sk {
		sk[i], _ = newPrivateKey()
	}
	for i := range p.dev {
		p.bind[i] = &tapBind{Bind: binds[i], sent: make(map[string]int)}
		p.ip[i] = netip.AddrFrom4([4]byte{1, 0, 0, byte(i + 1)})
		ct := tuntest.NewChannelTUN()
		var opts []Option
		if i == 0 {
			opts = []Option{WithOffload(p.f), WithMetrics(Metrics{MessageTransportRXDroppedReplay: p.stats})}
		}
		p.dev[i] = NewDevice(ct.TUN(), p.bind[i], NewLogger(LogLevelError, fmt.Sprintf("dev%d: ", i)), opts...)
		t.Cleanup(p.dev[i].Close)
		done := make(chan struct{})
		t.Cleanup(func() { close(done) })
		go func() {
			for {
				select {
				case <-ct.Inbound:
					p.got[i].Add(1)
				case <-done:
					return
				}
			}
		}()
	}
	for i := range p.dev {
		p.dev[i].SetPrivateKey(sk[i])
		var err error
		if p.peer[i], err = p.dev[i].NewPeer(sk[i^1].publicKey()); err != nil {
			t.Fatal(err)
		}
		p.peer[i].SetAllowedIPs([]netip.Prefix{netip.PrefixFrom(p.ip[i^1], 32)})
		p.peer[i].endpoint.Lock() // the TUN's own up event may run now
		p.peer[i].endpoint.val = bindtest.ChannelEndpoint(1 + i)
		p.peer[i].endpoint.Unlock()
		if err := p.dev[i].Up(); err != nil {
			t.Fatal(err)
		}
		p.peer[i].Start() // Up does nothing if the TUN's event came first
	}
	p.ep = p.peer[0].endpoint.val
	recv := func(b []byte) bool {
		if !p.fast.Load() {
			return false
		}
		pkt, ok := p.f.peer().fastRecv(b)
		if len(pkt) != 0 {
			p.got[0].Add(1)
		}
		return ok
	}
	p.bind[0].recv.Store(&recv)
	return p
}

// send sends one packet from device i, through the data plane if possible.
func (p *offloadPair) send(i int) {
	msg := tuntest.Ping(p.ip[i^1], p.ip[i])
	if i == 0 && p.fast.Load() && p.f.peer().fastSend(msg, func(b []byte) {
		p.bind[0].Send([][]byte{b}, p.ep, 0)
	}) {
		return
	}
	p.slowSend(i)
}

// slowSend lets the Go device i send one packet.
func (p *offloadPair) slowSend(i int) {
	msg := tuntest.Ping(p.ip[i^1], p.ip[i])
	elem := p.dev[i].GetOutboundElement()
	elem.buffer = p.dev[i].getPacketBuf()
	elem.plaintextOffset = tun.ReadPacketSpacing
	n := copy(elem.buffer.slab[elem.plaintextOffset:], msg)
	elem.packet = elem.buffer.slab[elem.plaintextOffset : elem.plaintextOffset+n]
	c := p.dev[i].GetOutboundElementsContainer()
	c.elems = append(c.elems, elem)
	p.peer[i].SendStagedPackets(p.peer[i].StagePackets(c))
}

// settle waits until nothing is due any more and forgets what was sent.
func (p *offloadPair) settle() {
	time.Sleep(40 * time.Second)
	synctest.Wait()
	for i := range p.bind {
		p.bind[i].counts()
		p.got[i].Store(0)
	}
}

func (p *offloadPair) expect(i int, kind string, want int) (sent map[string]int) {
	p.t.Helper()
	sent = p.bind[i].counts()
	if sent[kind] != want {
		p.t.Errorf("device %d sent %d %s, want %d; all: %v", i, sent[kind], kind, want, sent)
	}
	return sent
}

// TestOffloadTimers verifies that with offload there are exactly the handshakes
// and keepalives that there are without.
func TestOffloadTimers(t *testing.T) {
	const out, in = 0, 1
	cases := []struct {
		name      string
		dirs      []int
		dead      bool   // the remote does not answer
		keepalive [2]int // sent by device 0 and 1
		handshake int    // initial initiations of device 0
	}{
		{name: "out", dirs: []int{out}, keepalive: [2]int{0, 1}},
		{name: "in", dirs: []int{in}, keepalive: [2]int{1, 0}},
		{name: "rx-then-tx", dirs: []int{in, out}, keepalive: [2]int{0, 1}},
		{name: "tx-then-rx", dirs: []int{out, in}, keepalive: [2]int{1, 0}},
		{name: "in-out-in", dirs: []int{in, out, in}, keepalive: [2]int{1, 0}},
		{name: "out-dead", dirs: []int{out}, dead: true, handshake: 1},
	}
	for _, mode := range []string{"fast", "go", "mixed"} {
		for _, tc := range cases {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					p := newOffloadPair(t)
					p.send(0)
					p.settle()
					p.fast.Store(mode != "go")
					p.bind[0].drop.Store(tc.dead)
					for _, d := range tc.dirs {
						for i := range 10 {
							if mode == "mixed" {
								p.fast.Store(i%2 == 0)
							}
							p.send(d)
							time.Sleep(20 * time.Millisecond)
						}
					}
					if tc.dead {
						// Handshake after 15 s and up to 334 ms, no retry before 5 s later.
						time.Sleep(14 * time.Second)
						synctest.Wait()
						p.expect(0, "initiation", 0)
						time.Sleep(5 * time.Second)
						synctest.Wait()
						p.expect(0, "initiation", tc.handshake)
						return
					}
					time.Sleep(60 * time.Second)
					synctest.Wait()
					for i, want := range tc.keepalive {
						if i == 1 && want == 1 && p.bind[1].countOf("keepalive") == 2 {
							want = 2 // the Go path may send another one after 10 s, see needAnotherKeepalive
						}
						if sent := p.expect(i, "keepalive", want); sent["initiation"] != 0 {
							t.Errorf("device %d sent %d initiations", i, sent["initiation"])
						}
					}
					for i := range p.got {
						want := 0
						for _, d := range tc.dirs {
							if d != i {
								want += 10
							}
						}
						if got := p.got[i].Load(); got != int64(want) {
							t.Errorf("device %d got %d packets, want %d", i, got, want)
						}
					}
				})
			})
		}
	}
}

// TestOffloadKeepaliveAfterGiveUp: the keepalive timer must not be stuck after
// the retries of a handshake were exhausted while it was armed.
func TestOffloadKeepaliveAfterGiveUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newOffloadPair(t)
		p.send(0)
		p.settle()
		p.fast.Store(true)

		// Keep the handshake of device 0 unanswered until it gives up, and make
		// it owe a keepalive at that moment.
		p.bind[0].drop.Store(true)
		p.peer[0].SendHandshakeInitiation(false)
		for p.peer[0].timers.handshakeAttempts.Load() <= MaxTimerHandshakes {
			time.Sleep(time.Second)
		}
		p.peer[0].noteDataReceived()
		st := p.f.peer().State()
		if st.KAArmed.Load() != 1 {
			t.Fatal("the keepalive timer is not armed")
		}
		time.Sleep(6 * time.Second)
		synctest.Wait()
		if got := st.RxUnackedSince.Load(); got != 0 {
			t.Error("giving up did not cancel the keepalive")
		}
		p.bind[0].counts()
		time.Sleep(KeepaliveTimeout)
		synctest.Wait()
		p.expect(0, "keepalive", 0)
		if st.KAArmed.Load() != 0 {
			t.Error("the keepalive timer is stuck")
		}

		p.bind[0].drop.Store(false)
		time.Sleep(RejectAfterTime)
		p.fast.Store(false)
		p.slowSend(0) // new session
		p.settle()
		p.fast.Store(true)
		p.send(1)
		time.Sleep(20 * time.Second)
		synctest.Wait()
		p.expect(0, "keepalive", 1)
	})
}

// TestOffloadRekey: fast packets alone cause the same rekeys as Go's.
func TestOffloadRekey(t *testing.T) {
	for _, tc := range []struct {
		name string
		from int
		want int
	}{
		{"send", 0, 5},    // after 120 s
		{"receive", 1, 5}, // with the first keepalive after 120 s
	} {
		for _, fast := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/fast=%v", tc.name, fast), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					p := newOffloadPair(t)
					p.slowSend(0) // device 0 is the initiator
					time.Sleep(time.Second)
					synctest.Wait()
					p.bind[0].counts()
					p.got[tc.from^1].Store(0)
					p.fast.Store(fast)
					const packets = 605
					for range packets {
						p.send(tc.from)
						// Not a divisor of KeepaliveTimeout: a packet and a timer at
						// the same moment would run in random order.
						time.Sleep(time.Second + 3*time.Millisecond)
					}
					synctest.Wait()
					p.expect(0, "initiation", tc.want)
					p.expect(1, "initiation", 0)
					if got := p.got[tc.from^1].Load(); got != packets {
						t.Errorf("got %d of %d packets", got, packets)
					}
				})
			})
		}
	}
}

// TestOffloadRekeyEvents: the events start a handshake only if the session is
// old enough, and not on a stopped peer.
func TestOffloadRekeyEvents(t *testing.T) {
	for _, tc := range []struct {
		e   OffloadEvent
		age time.Duration
	}{
		{OffloadRekeyTX, RekeyAfterTime},
		{OffloadRekeyRX, RejectAfterTime - KeepaliveTimeout - RekeyTimeout},
	} {
		synctest.Test(t, func(t *testing.T) {
			p := newOffloadPair(t)
			p.slowSend(0)
			time.Sleep(tc.age - time.Second)
			synctest.Wait()
			p.bind[0].counts()
			p.peer[0].handleOffloadEvent(tc.e)
			synctest.Wait()
			p.expect(0, "initiation", 0)
			time.Sleep(2 * time.Second)
			p.peer[0].handleOffloadEvent(tc.e)
			p.peer[0].handleOffloadEvent(tc.e)
			synctest.Wait()
			p.expect(0, "initiation", 1)
			time.Sleep(tc.age + time.Second)
			p.peer[0].Stop()
			p.bind[0].counts()
			p.peer[0].handleOffloadEvent(tc.e)
			synctest.Wait()
			p.expect(0, "initiation", 0)
		})
	}
}

// TestOffloadResponder verifies that the data plane does not send with a
// responder's new keypair before the initiator has confirmed it.
func TestOffloadResponder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newOffloadPair(t)
		// Stop the initiator's first data packet or keepalive on the new session.
		hold := func(b []byte) bool { return msgKind(b) == "data" || msgKind(b) == "keepalive" }
		p.bind[0].recv.Store(&hold)
		p.slowSend(1)
		synctest.Wait()
		fp := p.f.peer()
		kps := &p.peer[0].keypairs
		if kps.next.Load() == nil || kps.next.Load().off == nil {
			t.Fatal("no offloaded next keypair")
		}
		if fp.current != nil {
			t.Fatal("the data plane has the unconfirmed keypair")
		}
		if fp.fastSend(tuntest.Ping(p.ip[1], p.ip[0]), func([]byte) {}) {
			t.Fatal("sent with the unconfirmed keypair")
		}
		p.bind[0].recv.Store(nil)
		p.slowSend(1)
		synctest.Wait()
		if cur := kps.Current(); cur == nil || cur.off != OffloadSession(fp.current) {
			t.Error("the confirmed keypair is not active")
		}
	})
}

// TestOffloadActivation: whatever becomes the current keypair, the data plane
// never goes on with an older one, and an expired next is not activated.
func TestOffloadActivation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newOffloadPair(t)
		p.slowSend(0)
		synctest.Wait()
		fp := p.f.peer()
		if fp.current == nil {
			t.Fatal("no session")
		}
		old := fp.current
		fp.mu.Lock()
		fp.refuse = true
		fp.mu.Unlock()
		time.Sleep(RekeyAfterTime + time.Second)
		p.slowSend(0)
		synctest.Wait()
		if kp := p.peer[0].keypairs.Current(); kp.off != nil {
			t.Fatal("the keypair is offloaded")
		}
		if fp.current != nil || !old.revoked {
			t.Error("the data plane still uses the previous session")
		}

		// pause (section 7 of map-wireguard): next is confirmed after the expiry
		fp.mu.Lock()
		fp.refuse = false
		fp.mu.Unlock()
		hold := func(b []byte) bool { return msgKind(b) == "data" || msgKind(b) == "keepalive" }
		p.bind[0].recv.Store(&hold)
		time.Sleep(RejectAfterTime)
		p.slowSend(1)
		synctest.Wait()
		next := p.peer[0].keypairs.next.Load()
		if next == nil || next.off == nil {
			t.Fatal("no offloaded next keypair")
		}
		p.peer[0].ExpireCurrentKeypairs()
		if !p.peer[0].ReceivedWithKeypair(next) {
			t.Fatal("next was not confirmed")
		}
		if fp.current != nil {
			t.Error("an expired session was activated")
		}
	})
}

// TestOffloadNonce verifies that Go and the data plane draw from
// one counter while it expires.
func TestOffloadNonce(t *testing.T) {
	for _, start := range []uint64{0, RejectAfterMessages - 5000} {
		p := newFakeOffload().NewPeer(NoisePublicKey{}, nil).(*fakeOffloadPeer)
		var key [chacha20poly1305.KeySize]byte
		s := p.NewSession(&key, &key, 1, 2, true).(*fakeOffloadSession)
		kp := &Keypair{off: s}
		s.nonce.Store(start)
		const workers, rounds = 8, 20000
		got := make([][]uint64, workers)
		var wg sync.WaitGroup
		for i := range workers {
			wg.Go(func() {
				for range rounds {
					if i%2 == 0 {
						if n := kp.takeNonce(); n < RejectAfterMessages {
							got[i] = append(got[i], n)
						} else {
							kp.expireNonce()
						}
					} else if n, ok := s.take(); ok {
						got[i] = append(got[i], n)
					}
				}
			})
		}
		if start == 0 {
			wg.Go(func() {
				for kp.loadNonce() < workers*rounds/2 {
				}
				kp.expireNonce()
			})
		}
		wg.Wait()
		seen := make(map[uint64]bool)
		for _, ns := range got {
			for _, n := range ns {
				if seen[n] {
					t.Fatalf("nonce %d was used twice", n)
				}
				seen[n] = true
			}
		}
		if n := kp.loadNonce(); n < RejectAfterMessages {
			t.Errorf("the counter is %d after the expiry", n)
		}
	}
}

// TestOffloadReplay verifies that a packet is accepted once, by whoever comes first.
func TestOffloadReplay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newOffloadPair(t)
		p.send(0)
		p.settle()
		var last []byte
		tap := func(b []byte) bool { last = bytes.Clone(b); return true }
		fp := p.f.peer()
		inject := func() {
			ch := p.bind[1].Bind
			ch.Send([][]byte{last}, p.peer[1].endpoint.val, 0)
			synctest.Wait()
		}
		for _, first := range []string{"data plane", "go"} {
			p.bind[0].recv.Store(&tap)
			p.slowSend(1)
			synctest.Wait()
			p.bind[0].recv.Store(nil)
			p.got[0].Store(0)
			want := p.stats.Value() + 1
			if first == "go" {
				inject()
				if n := p.got[0].Load(); n != 1 {
					t.Errorf("go accepted %d packets", n)
				}
				if pkt, ok := fp.fastRecv(last); !ok || pkt != nil {
					t.Error("the data plane accepted a packet that Go had")
				}
				p.dev[0].LookupActivePeer(fp.pk) // folds the counters
			} else {
				if pkt, ok := fp.fastRecv(last); !ok || pkt == nil {
					t.Error("the data plane did not accept the packet")
				}
				inject()
				if n := p.got[0].Load(); n != 0 {
					t.Error("go accepted a packet that the data plane had")
				}
			}
			if got := p.stats.Value(); got != want {
				t.Errorf("%s first: %d replays counted, want %d", first, got, want)
			}
		}
	})
}

// TestOffloadStop: Stop races with BeginSymmetricSession.
func TestOffloadStop(t *testing.T) {
	f := newFakeOffload()
	sk, _ := newPrivateKey()
	dev := NewDevice(tuntest.NewChannelTUN().TUN(), bindtest.NewChannelBinds()[0], NewLogger(LogLevelError, ""), WithOffload(f))
	defer dev.Close()
	dev.SetPrivateKey(sk)
	rounds := 10000
	if testing.Short() {
		rounds = 500
	}
	pk := NoisePublicKey{1}
	peer, err := dev.NewPeer(pk)
	if err != nil {
		t.Fatal(err)
	}
	offloaded := 0
	for i := range rounds {
		peer.Start()
		hs := &peer.handshake
		hs.mutex.Lock()
		hs.state = handshakeResponseConsumed
		hs.localIndex, err = dev.indexTable.NewIndexForHandshake(peer, hs)
		if err != nil {
			t.Fatal(err)
		}
		hs.mutex.Unlock()
		var wg sync.WaitGroup
		var started atomic.Bool
		wg.Go(func() {
			started.Store(true)
			peer.BeginSymmetricSession()
		})
		for !started.Load() {
		}
		for t0 := time.Now(); time.Since(t0) < time.Duration(i%20)*time.Microsecond; {
		}
		peer.Stop()
		wg.Wait()
		fp := f.peer()
		if fp.current != nil {
			t.Fatal("a stopped peer has an active session")
		}
		for _, s := range fp.sessions {
			offloaded++
			if !s.revoked {
				t.Fatal("a session of a stopped peer is not revoked")
			}
		}
	}
	t.Logf("%d of %d sessions were created before Stop", offloaded, rounds)
	if offloaded == 0 || offloaded == rounds {
		t.Error("the test did not race")
	}
}

// TestOffloadUserSend: while a handshake on the next user packet is scheduled,
// the data plane leaves the packets to Go.
func TestOffloadUserSend(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newOffloadPair(t)
		p.send(0)
		p.settle()
		p.fast.Store(true)
		fp := p.f.peer()
		msg := tuntest.Ping(p.ip[1], p.ip[0])
		p.dev[0].ScheduleHandshakeOnUserSend(fp.pk)
		if fp.fastSend(msg, func([]byte) {}) {
			t.Error("the data plane did not leave the packet to Go")
		}
		p.slowSend(0)
		synctest.Wait()
		p.expect(0, "initiation", 1)
		if !fp.fastSend(msg, func([]byte) {}) {
			t.Error("the data plane is still on hold")
		}
	})
}

// verdictTUN is a TUN that accepts packets with verdicts.
type verdictTUN struct {
	tun.Device
	write func(bufs [][]byte, offset int, gens []uint64) (int, error)
}

func (t *verdictTUN) WriteToVerdict(flow int, bufs [][]byte, offset int, gens []uint64) (int, error) {
	return t.write(bufs, offset, gens)
}

func TestOffloadLearnIn(t *testing.T) {
	const off = MessageTransportOffsetContent
	pkt := func(s string) []byte { return append(make([]byte, off), s...) }
	f := newFakeOffload()
	vt := &verdictTUN{Device: tuntest.NewChannelTUN().TUN()}
	dev := NewDevice(vt, bindtest.NewChannelBinds()[0], NewLogger(LogLevelError, ""), WithOffload(f))
	defer dev.Close()
	peer, err := dev.NewPeer(NoisePublicKey{1})
	if err != nil {
		t.Fatal(err)
	}
	peer.Start()
	fp := f.peer()

	// b is dropped, d comes under another generation
	g := f.Gen()
	vt.write = func(bufs [][]byte, offset int, gens []uint64) (int, error) {
		bufs[1], bufs[2] = bufs[2], bufs[3]
		gens[0], gens[1], gens[2] = g, g, g+1
		return 3, nil
	}
	gens := make([]uint64, 8)
	if err := peer.writeTUNLearn([][]byte{pkt("a"), pkt("b"), pkt("c"), pkt("d")}, off, g, gens); err != nil {
		t.Fatal(err)
	}
	if want := []learned{{g, "a"}, {g, "c"}}; fmt.Sprint(fp.in) != fmt.Sprint(want) {
		t.Errorf("learned %v, want %v", fp.in, want)
	}

	// an error teaches nothing
	fp.in = nil
	vt.write = func(bufs [][]byte, offset int, gens []uint64) (int, error) {
		gens[0] = g
		return 1, errors.New("no")
	}
	if peer.writeTUNLearn([][]byte{pkt("a")}, off, g, gens) == nil {
		t.Error("no error")
	}
	if len(fp.in) != 0 {
		t.Errorf("learned %v", fp.in)
	}
}

// genTUN returns one packet per Read, with a FlowGen.
type genTUN struct {
	tun.Device
	c chan genPacket
}
type genPacket struct {
	b   []byte
	gen uint64
}

func (t *genTUN) Read(slab []byte, packets []tun.ReadPacket) (int, error) {
	p, ok := <-t.c
	if !ok {
		return 0, os.ErrClosed
	}
	n := copy(slab[tun.ReadPacketSpacing:], p.b)
	packets[0] = tun.ReadPacket{Offset: tun.ReadPacketSpacing, Size: n, FlowGen: p.gen}
	return 1, nil
}
func (t *genTUN) Queues() []tun.Queue { return []tun.Queue{t} }
func (t *genTUN) WriteTo(flow int, bufs [][]byte, offset int) (int, error) {
	return t.Device.Write(bufs, offset)
}

func TestOffloadLearnOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeOffload()
		gt := &genTUN{Device: tuntest.NewChannelTUN().TUN(), c: make(chan genPacket)}
		dev := NewDevice(gt, bindtest.NewChannelBinds()[0], NewLogger(LogLevelError, ""), WithOffload(f))
		defer dev.Close()
		defer close(gt.c)
		sk, _ := newPrivateKey()
		dev.SetPrivateKey(sk)
		peer, err := dev.NewPeer(NoisePublicKey{9}) // a valid point
		if err != nil {
			t.Fatal(err)
		}
		dst, src := netip.MustParseAddr("1.0.0.2"), netip.MustParseAddr("1.0.0.1")
		peer.SetAllowedIPs([]netip.Prefix{netip.PrefixFrom(dst, 32)})
		peer.Start()
		pkt := tuntest.Ping(dst, src)
		g := f.Gen()
		gt.c <- genPacket{pkt, 0}
		gt.c <- genPacket{pkt, g}
		gt.c <- genPacket{pkt, g + 1}                // not the current one
		gt.c <- genPacket{tuntest.Ping(src, dst), g} // no such peer
		synctest.Wait()
		if want := []learned{{g, string(pkt)}}; fmt.Sprint(f.peer().out) != fmt.Sprint(want) {
			t.Errorf("learned %x, want %x", f.peer().out, want)
		}
	})
}

// TestOffloadBumps: every change of a policy in this package ends the generation
// after the change.
func TestOffloadBumps(t *testing.T) {
	f := newFakeOffload()
	dev := NewDevice(tuntest.NewChannelTUN().TUN(), bindtest.NewChannelBinds()[0], NewLogger(LogLevelError, ""), WithOffload(f))
	defer dev.Close()
	pk := NoisePublicKey{1}
	peer, err := dev.NewPeer(pk)
	if err != nil {
		t.Fatal(err)
	}
	check := func(name string, want bool, fn func()) {
		t.Helper()
		before := f.Gen()
		fn()
		if got := f.Gen() != before; got != want {
			t.Errorf("%s: bumped = %v, want %v", name, got, want)
		}
	}
	ips := []netip.Prefix{netip.MustParsePrefix("1.0.0.1/32")}
	check("SetAllowedIPs", true, func() { peer.SetAllowedIPs(ips) })
	check("SetAllowedIPs without a change", false, func() { peer.SetAllowedIPs(ips) })
	check("SetPeerLookupFunc", true, func() { dev.SetPeerLookupFunc(nil) })
	check("SetPeerByIPPacketFunc", true, func() { dev.SetPeerByIPPacketFunc(nil) })
	uapi := "public_key=" + hex.EncodeToString(pk[:]) + "\nupdate_only=true\n"
	check("allowed_ip", true, func() { dev.IpcSet(uapi + "allowed_ip=1.0.0.3/32\n") })
	check("replace_allowed_ips", true, func() { dev.IpcSet(uapi + "replace_allowed_ips=true\n") })
	check("RemovePeer", true, func() { dev.RemovePeer(pk) })
}

// TestOffloadCounters: the data plane's bytes show up for every reader, also
// after a Stop.
func TestOffloadCounters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newOffloadPair(t)
		p.send(0)
		p.settle()
		peer := p.peer[0]
		pk := peer.handshake.remoteStatic
		p.dev[0].LookupActivePeer(pk)
		tx, rx := peer.txBytes.Load(), peer.rxBytes.Load()

		p.slowSend(0)
		p.slowSend(1)
		synctest.Wait()
		dtx, drx := peer.txBytes.Load()-tx, peer.rxBytes.Load()-rx
		p.fast.Store(true)
		p.send(0)
		p.send(1)
		synctest.Wait()
		p.dev[0].LookupActivePeer(pk)
		if got, want := peer.txBytes.Load(), tx+2*dtx; got != want {
			t.Errorf("tx bytes %d, want %d", got, want)
		}
		if got, want := peer.rxBytes.Load(), rx+2*drx; got != want {
			t.Errorf("rx bytes %d, want %d", got, want)
		}
		p.send(0)
		synctest.Wait()
		var buf bytes.Buffer
		p.dev[0].IpcGetOperation(&buf)
		if want := fmt.Sprintf("tx_bytes=%d\n", tx+3*dtx); !bytes.Contains(buf.Bytes(), []byte(want)) {
			t.Errorf("no %q in the status", want)
		}
		p.send(0)
		synctest.Wait()
		peer.Stop()
		if got, want := peer.txBytes.Load(), tx+4*dtx; got != want {
			t.Errorf("tx bytes after Stop %d, want %d", got, want)
		}
	})
}

// TestOffloadStoppedFlags: an event that arrives before isRunning is set must
// not leave the timer unarmed with its flag at 1.
func TestOffloadStoppedFlags(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newOffloadPair(t)
		peer := p.peer[0]
		peer.runningState.isRunning.Store(false)
		peer.noteDataReceived()
		peer.noteDataSent()
		if peer.timers.sendKeepalive.IsPending() || peer.timers.newHandshake.IsPending() {
			t.Fatal("a stopped peer has timers")
		}
		peer.runningState.isRunning.Store(true)
		peer.rearmOffloadTimers()
		if !peer.timers.sendKeepalive.IsPending() || !peer.timers.newHandshake.IsPending() {
			t.Error("the timers are not armed")
		}
	})
}
