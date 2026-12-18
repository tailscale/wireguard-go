/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"bytes"
	"encoding/hex"
	"expvar"
	"fmt"
	"io"
	"math/rand"
	"net/netip"
	"os"
	"runtime"
	"runtime/pprof"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/conn/bindtest"
	"github.com/tailscale/wireguard-go/tun"
	"github.com/tailscale/wireguard-go/tun/tuntest"
)

// uapiCfg returns a string that contains cfg formatted use with IpcSet.
// cfg is a series of alternating key/value strings.
// uapiCfg exists because editors and humans like to insert
// whitespace into configs, which can cause failures, some of which are silent.
// For example, a leading blank newline causes the remainder
// of the config to be silently ignored.
func uapiCfg(cfg ...string) string {
	if len(cfg)%2 != 0 {
		panic("odd number of args to uapiReader")
	}
	buf := new(bytes.Buffer)
	for i, s := range cfg {
		buf.WriteString(s)
		sep := byte('\n')
		if i%2 == 0 {
			sep = '='
		}
		buf.WriteByte(sep)
	}
	return buf.String()
}

// genConfigs generates a pair of configs that connect to each other.
// The configs use distinct, probably-usable ports.
func genConfigs(tb testing.TB, hybrid bool) (cfgs, endpointCfgs [2]string) {
	var key1, key2 NoisePrivateKey
	_, err := rand.Read(key1[:])
	if err != nil {
		tb.Errorf("unable to generate private key random bytes: %v", err)
	}
	_, err = rand.Read(key2[:])
	if err != nil {
		tb.Errorf("unable to generate private key random bytes: %v", err)
	}
	pub1, pub2 := key1.publicKey(), key2.publicKey()

	cfgs[0] = uapiCfg(
		"private_key", hex.EncodeToString(key1[:]),
		"listen_port", "0",
		"replace_peers", "true",
		"public_key", hex.EncodeToString(pub2[:]),
		"protocol_version", "1",
		"replace_allowed_ips", "true",
		"allowed_ip", "1.0.0.2/32",
		"hybrid", strconv.FormatBool(hybrid),
	)
	endpointCfgs[0] = uapiCfg(
		"public_key", hex.EncodeToString(pub2[:]),
		"endpoint", "127.0.0.1:%d",
	)
	cfgs[1] = uapiCfg(
		"private_key", hex.EncodeToString(key2[:]),
		"listen_port", "0",
		"replace_peers", "true",
		"public_key", hex.EncodeToString(pub1[:]),
		"protocol_version", "1",
		"replace_allowed_ips", "true",
		"allowed_ip", "1.0.0.1/32",
		"hybrid", strconv.FormatBool(hybrid),
	)
	endpointCfgs[1] = uapiCfg(
		"public_key", hex.EncodeToString(pub1[:]),
		"endpoint", "127.0.0.1:%d",
	)
	return
}

// A testPair is a pair of testPeers.
type testPair [2]testPeer

// A testPeer is a peer used for testing.
type testPeer struct {
	tun *tuntest.ChannelTUN
	dev *Device
	ip  netip.Addr
}

type SendDirection bool

const (
	Ping SendDirection = true
	Pong SendDirection = false
)

func (d SendDirection) String() string {
	if d == Ping {
		return "ping"
	}
	return "pong"
}

func (pair *testPair) Send(tb testing.TB, ping SendDirection, done chan struct{}) {
	tb.Helper()
	p0, p1 := pair[0], pair[1]
	if !ping {
		// pong is the new ping
		p0, p1 = p1, p0
	}
	msg := tuntest.Ping(p0.ip, p1.ip)
	p1.tun.Outbound <- msg
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	var err error
	select {
	case msgRecv := <-p0.tun.Inbound:
		if !bytes.Equal(msg, msgRecv) {
			err = fmt.Errorf("%s did not transit correctly", ping)
		}
	case <-timer.C:
		err = fmt.Errorf("%s did not transit", ping)
	case <-done:
	}
	if err != nil {
		// The error may have occurred because the test is done.
		select {
		case <-done:
			return
		default:
		}
		// Real error.
		tb.Error(err)
	}
}

// genTestPair creates a testPair.
func genTestPair(tb testing.TB, realSocket bool, hybrid bool, opts ...Option) (pair testPair) {
	return genTestPairQueues(tb, realSocket, hybrid, 1, opts...)
}

func genTestPairQueues(tb testing.TB, realSocket bool, hybrid bool, queues int, opts ...Option) (pair testPair) {
	var binds [2]conn.Bind
	if realSocket {
		binds[0], binds[1] = conn.NewDefaultBind(), conn.NewDefaultBind()
	} else {
		binds = bindtest.NewChannelBinds()
	}
	return genTestPairBinds(tb, binds, hybrid, queues, opts...)
}

// genTestPairBinds creates a testPair on the given binds.
func genTestPairBinds(tb testing.TB, binds [2]conn.Bind, hybrid bool, queues int, opts ...Option) (pair testPair) {
	cfg, endpointCfg := genConfigs(tb, hybrid)
	// Bring up a ChannelTun for each config.
	for i := range pair {
		p := &pair[i]
		p.tun = tuntest.NewMultiQueueChannelTUN(queues)
		p.ip = netip.AddrFrom4([4]byte{1, 0, 0, byte(i + 1)})
		level := LogLevelVerbose
		if _, ok := tb.(*testing.B); ok && !testing.Verbose() {
			level = LogLevelError
		}
		p.dev = NewDevice(p.tun.TUN(), binds[i], NewLogger(level, fmt.Sprintf("dev%d: ", i)), opts...)
		if err := p.dev.IpcSet(cfg[i]); err != nil {
			tb.Errorf("failed to configure device %d: %v", i, err)
			p.dev.Close()
			continue
		}
		if err := p.dev.Up(); err != nil {
			tb.Errorf("failed to bring up device %d: %v", i, err)
			p.dev.Close()
			continue
		}
		endpointCfg[i^1] = fmt.Sprintf(endpointCfg[i^1], p.dev.net.port)
	}
	for i := range pair {
		p := &pair[i]
		if err := p.dev.IpcSet(endpointCfg[i]); err != nil {
			tb.Errorf("failed to configure device endpoint %d: %v", i, err)
			p.dev.Close()
			continue
		}
		// The device is ready. Close it when the test completes.
		tb.Cleanup(p.dev.Close)
	}
	return
}

// TestPriorityMessageOnEstablishment verifies that a message returned by a
// [PeerPriorityMessageFunc] is transmitted to and received by the remote peer
// when a session keypair is established, from both callback trigger sites.
func TestPriorityMessageOnEstablishment(t *testing.T) {
	cases := []struct {
		name                               string
		prioritySenderIsHandshakeInitiator bool
	}{
		// pair[1] is always the handshake initiator (see below), and we vary
		// which side has the callback set (prioritySender).
		{"received-with-keypair-trigger", false},
		{"handshake-resp-trigger", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			goroutineLeakCheck(t)
			pair := genTestPair(t, true, false)
			prioritySender, priorityReceiver := pair[0], pair[1]
			if tc.prioritySenderIsHandshakeInitiator {
				prioritySender, priorityReceiver = pair[1], pair[0]
			}

			// Flip the bits in the priority message dest IP so we can distinguish
			// it from a regular tuntest.Ping, which can also flow alongside
			// depending on which side has the callback set.
			priorityUniqueDst := priorityReceiver.ip.As4()
			for i := range priorityUniqueDst {
				priorityUniqueDst[i] = ^priorityUniqueDst[i]
			}
			priorityMsg := tuntest.Ping(netip.AddrFrom4(priorityUniqueDst), prioritySender.ip)

			var gotKey atomic.Pointer[NoisePublicKey]
			prioritySender.dev.SetPriorityMessageOnEstablishmentFunc(func(peer NoisePublicKey) []byte {
				k := peer
				gotKey.CompareAndSwap(nil, &k)
				return priorityMsg
			})

			// pair[1] is always the handshake initiator
			tunInjectedMsg := tuntest.Ping(pair[0].ip, pair[1].ip)
			pair[1].tun.Outbound <- tunInjectedMsg

			// Drain the priorityReceiver's TUN. The first message received
			// should be the priorityMsg.
			select {
			case got := <-priorityReceiver.tun.Inbound:
				if !bytes.Equal(got, priorityMsg) {
					t.Fatal("first msg on receiver TUN is not priorityMsg")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("timeout waiting for priorityMsg")
			}

			// If the priority message receiver is pair[0] (handshake responder),
			// it should also receive the tunInjectedMsg after the priorityMsg.
			if priorityReceiver == pair[0] {
				select {
				case got := <-priorityReceiver.tun.Inbound:
					if !bytes.Equal(got, tunInjectedMsg) {
						t.Error("second msg on receiver TUN is not tunInjectedMsg")
					}
				case <-time.After(5 * time.Second):
					t.Error("timeout waiting for tunInjectedMsg")
				}
			}

			// The callback should observe the remote peer's public key.
			priorityReceiver.dev.staticIdentity.RLock()
			wantKey := priorityReceiver.dev.staticIdentity.publicKey
			priorityReceiver.dev.staticIdentity.RUnlock()
			if k := gotKey.Load(); k == nil {
				t.Error("priority message callback was not invoked")
			} else if *k != wantKey {
				t.Errorf("callback peer key = %x, want %x", *k, wantKey)
			}
		})
	}
}

func forEachQueueCount(t *testing.T, fn func(t *testing.T, queues int)) {
	t.Helper()
	var testQueueCounts = []int{1, 4}
	for _, queues := range testQueueCounts {
		t.Run(fmt.Sprintf("queues=%d", queues), func(t *testing.T) {
			fn(t, queues)
		})
	}
}

func TestTwoDevicePing(t *testing.T) { forEachQueueCount(t, testTwoDevicePing) }

func testTwoDevicePing(t *testing.T, queues int) {
	goroutineLeakCheck(t)
	pair := genTestPairQueues(t, true, false, queues)
	t.Run("ping 1.0.0.1", func(t *testing.T) {
		pair.Send(t, Ping, nil)
	})
	t.Run("ping 1.0.0.2", func(t *testing.T) {
		pair.Send(t, Pong, nil)
	})
}

func TestUpDown(t *testing.T) { forEachQueueCount(t, testUpDown) }

func testUpDown(t *testing.T, queues int) {
	goroutineLeakCheck(t)
	const itrials = 50
	const otrials = 10

	for n := 0; n < otrials; n++ {
		pair := genTestPairQueues(t, false, false, queues)
		for i := range pair {
			for k := range pair[i].dev.peers.keyMap {
				pair[i].dev.IpcSet(fmt.Sprintf("public_key=%s\npersistent_keepalive_interval=1\n", hex.EncodeToString(k[:])))
			}
		}
		var wg sync.WaitGroup
		wg.Add(len(pair))
		for i := range pair {
			go func(d *Device) {
				defer wg.Done()
				for i := 0; i < itrials; i++ {
					if err := d.Up(); err != nil {
						t.Errorf("failed up bring up device: %v", err)
					}
					time.Sleep(time.Duration(rand.Intn(int(time.Nanosecond * (0x10000 - 1)))))
					if err := d.Down(); err != nil {
						t.Errorf("failed to bring down device: %v", err)
					}
					time.Sleep(time.Duration(rand.Intn(int(time.Nanosecond * (0x10000 - 1)))))
				}
			}(pair[i].dev)
		}
		wg.Wait()
		for i := range pair {
			pair[i].dev.Up()
			pair[i].dev.Close()
		}
	}
}

// TestConcurrencySafety does other things concurrently with tunnel use.
// It is intended to be used with the race detector to catch data races.
func TestConcurrencySafety(t *testing.T) { forEachQueueCount(t, testConcurrencySafety) }

func testConcurrencySafety(t *testing.T, queues int) {
	pair := genTestPairQueues(t, true, false, queues)
	done := make(chan struct{})

	const warmupIters = 10
	var warmup sync.WaitGroup
	warmup.Add(warmupIters)
	go func() {
		// Send data continuously back and forth until we're done.
		// Note that we may continue to attempt to send data
		// even after done is closed.
		i := warmupIters
		for ping := Ping; ; ping = !ping {
			pair.Send(t, ping, done)
			select {
			case <-done:
				return
			default:
			}
			if i > 0 {
				warmup.Done()
				i--
			}
		}
	}()
	warmup.Wait()

	applyCfg := func(cfg string) {
		err := pair[0].dev.IpcSet(cfg)
		if err != nil {
			t.Fatal(err)
		}
	}

	// Change persistent_keepalive_interval concurrently with tunnel use.
	t.Run("persistentKeepaliveInterval", func(t *testing.T) {
		var pub NoisePublicKey
		for key := range pair[0].dev.peers.keyMap {
			pub = key
			break
		}
		cfg := uapiCfg(
			"public_key", hex.EncodeToString(pub[:]),
			"persistent_keepalive_interval", "1",
		)
		for i := 0; i < 1000; i++ {
			applyCfg(cfg)
		}
	})

	// Change private keys concurrently with tunnel use.
	t.Run("privateKey", func(t *testing.T) {
		bad := uapiCfg("private_key", "7777777777777777777777777777777777777777777777777777777777777777")
		good := uapiCfg("private_key", hex.EncodeToString(pair[0].dev.staticIdentity.privateKey[:]))
		// Set iters to a large number like 1000 to flush out data races quickly.
		// Don't leave it large. That can cause logical races
		// in which the handshake is interleaved with key changes
		// such that the private key appears to be unchanging but
		// other state gets reset, which can cause handshake failures like
		// "Received packet with invalid mac1".
		const iters = 1
		for i := 0; i < iters; i++ {
			applyCfg(bad)
			applyCfg(good)
		}
	})

	// Perform bind updates and keepalive sends concurrently with tunnel use.
	t.Run("bindUpdate and keepalive", func(t *testing.T) {
		const iters = 10
		for i := 0; i < iters; i++ {
			for _, peer := range pair {
				peer.dev.BindUpdate()
				peer.dev.SendKeepalivesToPeersWithCurrentKeypair()
			}
		}
	})

	close(done)
}

func BenchmarkLatency(b *testing.B) {
	pair := genTestPair(b, true, false)

	// Establish a connection.
	pair.Send(b, Ping, nil)
	pair.Send(b, Pong, nil)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pair.Send(b, Ping, nil)
		pair.Send(b, Pong, nil)
	}
}

func BenchmarkThroughput(b *testing.B) {
	pair := genTestPair(b, true, false)

	// Establish a connection.
	pair.Send(b, Ping, nil)
	pair.Send(b, Pong, nil)

	// Measure how long it takes to receive b.N packets,
	// starting when we receive the first packet.
	var recv atomic.Uint64
	var elapsed time.Duration
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		var start time.Time
		for {
			<-pair[0].tun.Inbound
			new := recv.Add(1)
			if new == 1 {
				start = time.Now()
			}
			// Careful! Don't change this to else if; b.N can be equal to 1.
			if new == uint64(b.N) {
				elapsed = time.Since(start)
				return
			}
		}
	}()

	// Send packets as fast as we can until we've received enough.
	ping := tuntest.Ping(pair[0].ip, pair[1].ip)
	pingc := pair[1].tun.Outbound
	var sent uint64
	for recv.Load() != uint64(b.N) {
		sent++
		pingc <- ping
	}
	wg.Wait()

	b.ReportMetric(float64(elapsed)/float64(b.N), "ns/op")
	b.ReportMetric(1-float64(b.N)/float64(sent), "packet-loss")
}

func BenchmarkUAPIGet(b *testing.B) {
	pair := genTestPair(b, true, false)
	pair.Send(b, Ping, nil)
	pair.Send(b, Pong, nil)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pair[0].dev.IpcGetOperation(io.Discard)
	}
}

func goroutineLeakCheck(t *testing.T) {
	goroutines := func() (int, []byte) {
		p := pprof.Lookup("goroutine")
		b := new(bytes.Buffer)
		p.WriteTo(b, 1)
		return p.Count(), b.Bytes()
	}

	startGoroutines, startStacks := goroutines()
	t.Cleanup(func() {
		if t.Failed() {
			return
		}
		// Give goroutines time to exit, if they need it.
		for i := 0; i < 10000; i++ {
			if runtime.NumGoroutine() <= startGoroutines {
				return
			}
			time.Sleep(1 * time.Millisecond)
		}
		endGoroutines, endStacks := goroutines()
		t.Logf("starting stacks:\n%s\n", startStacks)
		t.Logf("ending stacks:\n%s\n", endStacks)
		t.Fatalf("expected %d goroutines, got %d, leak?", startGoroutines, endGoroutines)
	})
}

type fakeBindSized struct {
	size int
}

func (b *fakeBindSized) Open(port uint16) (fns []conn.ReceiveFunc, actualPort uint16, err error) {
	return nil, 0, nil
}
func (b *fakeBindSized) Close() error                                           { return nil }
func (b *fakeBindSized) SetMark(mark uint32) error                              { return nil }
func (b *fakeBindSized) Send(bufs [][]byte, ep conn.Endpoint, offset int) error { return nil }
func (b *fakeBindSized) ParseEndpoint(s string) (conn.Endpoint, error)          { return nil, nil }
func (b *fakeBindSized) BatchSize() int                                         { return b.size }

type fakeTUNDeviceSized struct {
	size int
}

func (t *fakeTUNDeviceSized) File() *os.File { return nil }
func (t *fakeTUNDeviceSized) Read(slab []byte, packets []tun.ReadPacket) (n int, err error) {
	return 0, nil
}
func (t *fakeTUNDeviceSized) Write(bufs [][]byte, offset int) (int, error) { return 0, nil }
func (t *fakeTUNDeviceSized) MTU() (int, error)                            { return 0, nil }
func (t *fakeTUNDeviceSized) Name() (string, error)                        { return "", nil }
func (t *fakeTUNDeviceSized) Events() <-chan tun.Event                     { return nil }
func (t *fakeTUNDeviceSized) Close() error                                 { return nil }
func (t *fakeTUNDeviceSized) BatchSize() int                               { return t.size }

func TestBatchSize(t *testing.T) {
	d := Device{}

	d.net.bind = &fakeBindSized{1}
	d.tun.device = &fakeTUNDeviceSized{1}
	if want, got := 1, d.BatchSize(); got != want {
		t.Errorf("expected batch size %d, got %d", want, got)
	}

	d.net.bind = &fakeBindSized{1}
	d.tun.device = &fakeTUNDeviceSized{128}
	if want, got := 128, d.BatchSize(); got != want {
		t.Errorf("expected batch size %d, got %d", want, got)
	}

	d.net.bind = &fakeBindSized{128}
	d.tun.device = &fakeTUNDeviceSized{1}
	if want, got := 128, d.BatchSize(); got != want {
		t.Errorf("expected batch size %d, got %d", want, got)
	}

	d.net.bind = &fakeBindSized{128}
	d.tun.device = &fakeTUNDeviceSized{128}
	if want, got := 128, d.BatchSize(); got != want {
		t.Errorf("expected batch size %d, got %d", want, got)
	}
}

// BenchmarkQueueOutboundIfRunning benchmarks [Peer.queueOutboundIfRunning]
// alongside alternative approaches.
func BenchmarkQueueOutboundIfRunning(b *testing.B) {
	p := &Peer{device: &Device{}}
	p.runningState.isRunning.Store(true)
	elems := &QueueOutboundElementsContainer{}
	initChannels := func(b *testing.B) {
		p.device.queue.encryption = &outboundQueue{c: make(chan *QueueOutboundElementsContainer, b.N)}
		p.queue.outbound = make(chan *QueueOutboundElementsContainer, b.N)
	}

	b.Run("queueOutboundIfRunning", func(b *testing.B) {
		initChannels(b)
		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			p.queueOutboundIfRunning(elems)
		}
	})

	// This is equivalent to the logic that preceded [Peer.queueOutboundIfRunning].
	// The atomic load raced with [Peer.Stop], making it deadlock and leak
	// prone.
	b.Run("racey-load-bare-write", func(b *testing.B) {
		initChannels(b)
		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			if p.runningState.isRunning.Load() {
				elems.filling.Add(1)
				p.queue.outbound <- elems
				p.device.queue.encryption.c <- elems
			}
		}
	})

	// Adding a select{} is a valid and correct alternative approach to
	// [Peer.queueOutboundIfRunning], but select{} with multi-channel cases
	// tends to underperform the atomics-based approach.
	b.Run("2-channel-select", func(b *testing.B) {
		initChannels(b)
		closedCh := make(chan struct{})
		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			elems.filling.Add(1)
			select {
			case p.queue.outbound <- elems:
			case <-closedCh:
			}
			p.device.queue.encryption.c <- elems
		}
	})
}

func TestPeerIfRunningWaitQueueActors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		device := newSynctestCapableDevice(t)
		peer := &Peer{device: device}
		// unbuffered so we can durably block and verify [Peer.waitQueueActors]
		// drains.
		peer.queue.inbound = make(chan *QueueInboundElementsContainer)
		peer.queue.outbound = make(chan *QueueOutboundElementsContainer)

		// mark peer as running
		peer.runningState.isRunning.Store(true)

		elems := device.GetOutboundElementsContainer()
		actorDone := make(chan bool, 1)
		go func() {
			actorDone <- peer.doIfRunning(func() {
				peer.queue.outbound <- elems
			})
		}()

		// actor should be blocked writing to the unbuffered channel
		synctest.Wait()
		if got := peer.runningState.queueWriters.Load(); got != 1 {
			t.Fatalf("queue writers = %d, want 1", got)
		}

		// mark peer as stopping
		peer.runningState.isRunning.Store(false)

		// waitQueueActors should drain the channel, unblock the actor, and
		// wait until it exits its critical section
		peer.waitQueueActors()

		if ran := <-actorDone; !ran {
			t.Fatal("ifRunning crit did not run")
		}
		if got := peer.runningState.queueWriters.Load(); got != 0 {
			t.Fatalf("queue writers = %d, want 0", got)
		}
	})
}

func TestDeviceConfig(t *testing.T) {
	c := defaultConfig()
	if c.queueStagedSize != DefaultQueueStagedSize ||
		c.queueOutboundSize != DefaultQueueOutboundSize ||
		c.queueInboundSize != DefaultQueueInboundSize ||
		c.queueHandshakeSize != DefaultQueueHandshakeSize ||
		c.queueStagedGlobalLimit != DefaultQueueStagedGlobalLimit {
		t.Fatalf("default device config: %+v", c)
	}

}

func TestDeviceOptions(t *testing.T) {
	c := defaultConfig()
	opts := []Option{
		WithQueueStagedSize(1),
		WithQueueOutboundSize(2),
		WithQueueInboundSize(3),
		WithQueueHandshakeSize(4),
		WithPeerQueueOutboundSize(5),
		WithPeerQueueInboundSize(6),
		WithQueueStagedGlobalLimit(7),
	}
	for _, opt := range opts {
		opt.apply(&c)
	}
	if c.queueStagedSize != 1 ||
		c.queueOutboundSize != 2 ||
		c.queueInboundSize != 3 ||
		c.queueHandshakeSize != 4 ||
		c.peerQueueOutboundSize != 5 ||
		c.peerQueueInboundSize != 6 ||
		c.queueStagedGlobalLimit != 7 {
		t.Fatalf("configured device config: %+v", c)
	}
}

func TestDeviceOptionsResolve(t *testing.T) {
	c := defaultConfig()
	opts := []Option{
		WithPeerQueueOutboundSize(5),
		WithPeerQueueInboundSize(6),
		WithQueueStagedSize(1),
		WithQueueOutboundSize(2),
		WithQueueInboundSize(3),
		WithQueueHandshakeSize(4),
	}
	for _, opt := range opts {
		opt.apply(&c)
	}
	c.resolve()
	if c.queueStagedSize != 1 ||
		c.queueOutboundSize != 2 ||
		c.queueInboundSize != 3 ||
		c.queueHandshakeSize != 4 ||
		c.peerQueueOutboundSize != 5 ||
		c.peerQueueInboundSize != 6 {
		t.Fatalf("resolved device config: %+v", c)
	}
}

func TestPopulatePoolsPacketBufs(t *testing.T) {
	wantSingleSmallSize := singlePacketSlabSize
	wantSingleDistinct := singlePacketSlabSize >= minPacketBufSizeForDistinctSmallPool
	if wantSingleDistinct {
		wantSingleSmallSize = smallPacketBufSize
	}

	tests := []struct {
		name           string
		batchSize      int
		wantDistinct   bool
		wantPacketSize int
		wantSmallSize  int
	}{
		{
			name:           "single",
			batchSize:      1,
			wantDistinct:   wantSingleDistinct,
			wantPacketSize: singlePacketSlabSize,
			wantSmallSize:  wantSingleSmallSize,
		},
		{
			name:           "batched",
			batchSize:      2,
			wantDistinct:   true,
			wantPacketSize: batchingSlabSize,
			wantSmallSize:  smallPacketBufSize,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			device := new(Device)
			device.net.bind = &fakeBindSized{size: tt.batchSize}
			device.tun.device = &fakeTUNDeviceSized{size: tt.batchSize}
			device.PopulatePools()

			if got := device.hasDistinctSmallPacketBufPool(); got != tt.wantDistinct {
				t.Fatalf("distinct small pool = %v, want %v", got, tt.wantDistinct)
			}

			buf := device.getPacketBuf()
			gotPacketSize := len(buf.slab)
			buf.decRef()

			buf = device.getSmallPacketBuf()
			gotSmallSize := len(buf.slab)
			buf.decRef()

			if gotPacketSize != tt.wantPacketSize {
				t.Errorf("packet buffer size = %d, want %d",
					gotPacketSize, tt.wantPacketSize)
			}
			if gotSmallSize != tt.wantSmallSize {
				t.Errorf("small packet buffer size = %d, want %d",
					gotSmallSize, tt.wantSmallSize)
			}
		})
	}
}

func TestMessageInitiationMetrics(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var initial, retry expvar.Int
		dev := newSynctestCapableDevice(t,
			WithMetrics(Metrics{
				MessageInitiationTXAttemptInitial: &initial,
				MessageInitiationTXAttemptRetry:   &retry,
			}),
		)

		sk, err := newPrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		peer, err := dev.NewPeer(sk.publicKey())
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()

		// We intentionally leave the [Device] down, to suppress timer-triggered
		// handshakes, but start the [Peer] so it creates the handshakes.
		peer.Start()

		// We intentionally leave [Peer.endpoint] unconfigured, so that
		// [Peer.SendBuffers] returns an error. We expect network send attempt
		// counters to still increment.
		if err := peer.SendHandshakeInitiation(false); err == nil {
			t.Fatal("expected send error")
		}
		if got := initial.Value(); got != 1 {
			t.Fatalf("initial attempts = %d, want 1", got)
		}
		if got := retry.Value(); got != 0 {
			t.Fatalf("retry attempts = %d, want 0", got)
		}

		// Since we didn't advance the clock, SendHandshakeInitiation should
		// suppress due to [RekeyTimeout], and counters should remain unchanged.
		if err := peer.SendHandshakeInitiation(false); err != nil {
			t.Fatal(err)
		}
		if got := initial.Value(); got != 1 {
			t.Fatalf("initial attempts after suppression = %d, want 1", got)
		}
		if got := retry.Value(); got != 0 {
			t.Fatalf("retry attempts after suppression = %d, want 0", got)
		}

		time.Sleep(RekeyTimeout)

		if err := peer.SendHandshakeInitiation(true); err == nil {
			t.Fatal("expected send error")
		}
		if got := initial.Value(); got != 1 {
			t.Fatalf("initial attempts = %d, want 1", got)
		}
		if got := retry.Value(); got != 1 {
			t.Fatalf("retry attempts = %d, want 1", got)
		}
	})
}

func TestHandshakeMetrics(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var initial, retry, response, initiatorCompleted, responderCompleted expvar.Int
		pair := genTestPair(t, false, false, WithMetrics(Metrics{
			MessageInitiationTXAttemptInitial: &initial,
			MessageInitiationTXAttemptRetry:   &retry,
			MessageResponseTXAttempt:          &response,
			HandshakeInitiatorCompleted:       &initiatorCompleted,
			HandshakeResponderCompleted:       &responderCompleted,
		}))

		pair.Send(t, Ping, nil)
		// pair.Send returns only after the encrypted packet crosses the tunnel,
		// so the handshake must have completed. Within the synctest bubble, the
		// handshake runs without advancing fake time, so no initiation retry
		// can race with the assertions below.
		metricAssertions := []struct {
			name    string
			counter *expvar.Int
			want    int64
		}{
			{"initial attempts", &initial, 1},
			{"retry attempts", &retry, 0},
			{"response attempts", &response, 1},
			{"initiator completions", &initiatorCompleted, 1},
			{"responder completions", &responderCompleted, 1},
		}
		for _, tt := range metricAssertions {
			if got := tt.counter.Value(); got != tt.want {
				t.Errorf("%s = %d, want %d", tt.name, got, tt.want)
			}
		}
	})
}

func TestHybridHandshakeMetrics(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var initial, retry, forceRetry, response, initiatorCompleted, responderCompleted expvar.Int
		pair := genTestPair(t, false, true, WithMetrics(Metrics{
			MessageHybridInitiationTXAttemptInitial:    &initial,
			MessageHybridInitiationTXAttemptRetry:      &retry,
			MessageHybridInitiationTXAttemptForceRetry: &forceRetry,
			MessageHybridResponseTXAttempt:             &response,
			HandshakeHybridInitiatorCompleted:          &initiatorCompleted,
			HandshakeHybridResponderCompleted:          &responderCompleted,
		}))

		pair.Send(t, Ping, nil)
		// pair.Send returns only after the encrypted packet crosses the tunnel,
		// so the handshake must have completed. Within the synctest bubble, the
		// handshake runs without advancing fake time, so no initiation retry
		// can race with the assertions below.
		metricAssertions := []struct {
			name    string
			counter *expvar.Int
			want    int64
		}{
			{"initial attempts", &initial, 1},
			{"retry attempts", &retry, 0},
			{"forced retry bit attempts", &forceRetry, 0},
			{"response attempts", &response, 1},
			{"initiator completions", &initiatorCompleted, 1},
			{"responder completions", &responderCompleted, 1},
		}
		for _, tt := range metricAssertions {
			if got := tt.counter.Value(); got != tt.want {
				t.Errorf("%s = %d, want %d", tt.name, got, tt.want)
			}
		}

		// advance time by RekeyTimeout, so that the next handshake counts
		// as an "force retry bit" attempt
		time.Sleep(RekeyTimeout)
		peer := pair[1].dev.LookupPeer(pair[0].dev.staticIdentity.publicKey)
		before := forceRetry.Value()
		if err := peer.SendHandshakeInitiation(false); err != nil {
			t.Fatal(err)
		}
		if got := forceRetry.Value() - before; got != 1 {
			t.Errorf("manual initiation added %d force retry attempts, want 1", got)
		}
	})
}

func TestPeerSessionInfo(t *testing.T) {
	expiries := []struct {
		name   string
		expire func(pair testPair)
	}{
		{"aged", func(testPair) { time.Sleep(RejectAfterTime) }},
		{"expired", func(pair testPair) {
			for i := range pair {
				pair[i].dev.LookupPeer(pair[i^1].dev.staticIdentity.publicKey).ExpireCurrentKeypairs()
			}
		}},
	}
	for _, hybrid := range []bool{false, true} {
		for _, expiry := range expiries {
			t.Run(fmt.Sprintf("hybrid=%v/%s", hybrid, expiry.name), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					var last [2]atomic.Pointer[PeerSessionInfo]
					pair := genTestPair(t, false, hybrid)
					for i := range pair {
						pair[i].dev.SetSessionStateFunc(func(_ NoisePublicKey, si PeerSessionInfo) {
							last[i].Store(&si)
						})
					}

					pair.Send(t, Ping, nil)
					synctest.Wait()
					for i := range pair {
						got := last[i].Load()
						want := PeerSessionInfo{State: PeerSessionEstablished, Hybrid: hybrid}
						if got == nil || *got != want {
							t.Errorf("peer %d: session info = %+v, want %+v", i, got, want)
						}
					}

					expiry.expire(pair)
					synctest.Wait()
					for i := range pair {
						got := last[i].Load()
						want := PeerSessionInfo{State: PeerSessionExpired}
						if got == nil || *got != want {
							t.Errorf("peer %d: session info = %+v, want %+v", i, got, want)
						}
					}
				})
			})
		}
	}
}

func TestWithQueueStagedGlobalLimit(t *testing.T) {
	tests := []struct {
		name string
		opts []Option
		want int64
	}{
		{"default", nil, int64(DefaultQueueStagedGlobalLimit)},
		{"disabled", []Option{WithQueueStagedGlobalLimit(0)}, 0},
		{"raised", []Option{WithQueueStagedGlobalLimit(1)}, 2},
		{"preserved", []Option{WithQueueStagedGlobalLimit(3)}, 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := append([]Option{WithQueueStagedSize(2)}, tt.opts...)
			dev := newSynctestCapableDevice(t, opts...)
			if got := dev.config.queueStagedGlobalLimit; got != tt.want {
				t.Fatalf("global limit = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestStagedGlobalLimitAccounting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dev := newSynctestCapableDevice(t,
			WithQueueStagedSize(2), WithQueueStagedGlobalLimit(2))
		if err := dev.Up(); err != nil {
			t.Fatal(err)
		}
		var peers [2]*Peer
		for i := range peers {
			sk, err := newPrivateKey()
			if err != nil {
				t.Fatal(err)
			}
			peers[i], err = dev.NewPeer(sk.publicKey())
			if err != nil {
				t.Fatal(err)
			}
			peers[i].Start()
		}
		stage := func(peer *Peer) {
			elem := dev.GetOutboundElement()
			elem.buffer = dev.getSmallPacketBuf()
			container := dev.GetOutboundElementsContainer()
			container.elems = append(container.elems, elem)
			peer.SendStagedPackets(peer.StagePackets(container))
		}
		wantStagedLens := func(want0, want1 int) {
			t.Helper()
			for i, want := range []int{want0, want1} {
				if got := len(peers[i].queue.staged); got != want {
					t.Fatalf("peer %d staged = %d, want %d", i, got, want)
				}
			}
			if got := dev.queue.stagedCount.Load(); got != int64(want0+want1) {
				t.Fatalf("staged count = %d, want %d", got, want0+want1)
			}
		}

		// Neither peer can complete a handshake w/o explicit endpoints, and
		// we're in a synctest bubble that prevents handshake failure from
		// flushing, so containers remain staged.
		stage(peers[0])
		stage(peers[0])
		wantStagedLens(2, 0) // At global limit.
		stage(peers[1])      // The global limit applies across peers, this should be dropped.
		wantStagedLens(2, 0)
		stage(peers[0]) // Replacing a full queue's oldest container is net zero.
		wantStagedLens(2, 0)

		peers[0].FlushStagedPackets(1) // Explicitly flush one container, leaving one outstanding.
		wantStagedLens(1, 0)
		stage(peers[1]) // Flushing returns capacity to the device-wide limit.
		wantStagedLens(1, 1)
		for _, peer := range peers {
			peer.FlushStagedPackets(0)
		}
		wantStagedLens(0, 0)
	})
}
