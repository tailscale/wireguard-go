/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package tun

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"
	_ "unsafe"

	"github.com/tailscale/wireguard-go/conn"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
)

const (
	rateMeasurementGranularity = uint64((time.Second / 2) / time.Nanosecond)
	spinloopRateThreshold      = 800000000 / 8                                   // 800mbps
	spinloopDuration           = uint64(time.Millisecond / 80 / time.Nanosecond) // ~1gbit/s
)

type rateJuggler struct {
	current       atomic.Uint64
	nextByteCount atomic.Uint64
	nextStartTime atomic.Int64
	changing      atomic.Bool
}

type NativeTun struct {
	wt        *wintun.Adapter
	name      string
	handle    windows.Handle
	rate      rateJuggler
	session   wintun.Session
	readWait  windows.Handle
	events    chan Event
	running   sync.WaitGroup
	closeOnce sync.Once
	close     atomic.Bool
	forcedMTU int
	outSizes  []int

	readMu      sync.Mutex // held by Read and acquired by Close before ending the session
	pendingRead []byte     // borrowed from the Wintun ring until the next Read or Close
}

var (
	WintunTunnelType          = "WireGuard"
	WintunStaticRequestedGUID *windows.GUID
)

//go:linkname procyield runtime.procyield
func procyield(cycles uint32)

//go:linkname nanotime runtime.nanotime
func nanotime() int64

// CreateTUN creates a Wintun interface with the given name. Should a Wintun
// interface with the same name exist, it is reused.
func CreateTUN(ifname string, mtu int, _ ...Option) (Device, error) {
	return CreateTUNWithRequestedGUID(ifname, WintunStaticRequestedGUID, mtu)
}

// CreateTUNWithRequestedGUID creates a Wintun interface with the given name and
// a requested GUID. Should a Wintun interface with the same name exist, it is reused.
func CreateTUNWithRequestedGUID(ifname string, requestedGUID *windows.GUID, mtu int) (Device, error) {
	wt, err := wintun.CreateAdapter(ifname, WintunTunnelType, requestedGUID)
	if err != nil {
		return nil, fmt.Errorf("Error creating interface: %w", err)
	}

	forcedMTU := 1420
	if mtu > 0 {
		forcedMTU = mtu
	}

	tun := &NativeTun{
		wt:        wt,
		name:      ifname,
		handle:    windows.InvalidHandle,
		events:    make(chan Event, 10),
		forcedMTU: forcedMTU,
	}

	tun.session, err = wt.StartSession(0x800000) // Ring capacity, 8 MiB
	if err != nil {
		tun.wt.Close()
		close(tun.events)
		return nil, fmt.Errorf("Error starting session: %w", err)
	}
	tun.readWait = tun.session.ReadWaitEvent()
	return tun, nil
}

func (tun *NativeTun) Name() (string, error) {
	return tun.name, nil
}

func (tun *NativeTun) File() *os.File {
	return nil
}

func (tun *NativeTun) Events() <-chan Event {
	return tun.events
}

func (tun *NativeTun) Close() error {
	tun.closeOnce.Do(func() {
		tun.close.Store(true)
		windows.SetEvent(tun.readWait)
		tun.readMu.Lock()
		if tun.pendingRead != nil {
			tun.session.ReleaseReceivePacket(tun.pendingRead)
			tun.pendingRead = nil
		}
		tun.readMu.Unlock()
		tun.running.Wait()
		tun.session.End()
		if tun.wt != nil {
			tun.wt.Close()
		}
		close(tun.events)
	})
	return nil
}

func (tun *NativeTun) MTU() (int, error) {
	return tun.forcedMTU, nil
}

// TODO: This is a temporary hack. We really need to be monitoring the interface in real time and adapting to MTU changes.
func (tun *NativeTun) ForceMTU(mtu int) {
	if tun.close.Load() {
		return
	}
	update := tun.forcedMTU != mtu
	tun.forcedMTU = mtu
	if update {
		tun.events <- EventMTUUpdate
	}
}

func (tun *NativeTun) BatchSize() int {
	return conn.IdealBatchSize
}

// Read and Write each assume a single caller; they may run concurrently.

func (tun *NativeTun) Read(slab []byte, packets []ReadPacket) (int, error) {
	tun.readMu.Lock()
	defer tun.readMu.Unlock()

	if tun.close.Load() {
		return 0, os.ErrClosed
	}
	if len(packets) == 0 || len(slab) < 2*ReadPacketSpacing {
		return 0, ErrTooManySegments
	}

	n, offset := 0, ReadPacketSpacing
	end := len(slab) - ReadPacketSpacing
retry:
	start := nanotime()
	shouldSpin := tun.rate.current.Load() >= spinloopRateThreshold && uint64(start-tun.rate.nextStartTime.Load()) <= rateMeasurementGranularity*2
	for n < min(len(packets), tun.BatchSize()) {
		if tun.close.Load() {
			return n, os.ErrClosed
		}
		packet := tun.pendingRead
		tun.pendingRead = nil
		var err error
		if packet == nil {
			packet, err = tun.session.ReceivePacket()
		}
		switch err {
		case nil:
			if len(packet) > end-offset {
				if n > 0 {
					// Keep ownership of this ring packet until the next Read.
					tun.pendingRead = packet
					return n, nil
				}
				tun.session.ReleaseReceivePacket(packet)
				return 0, ErrTooManySegments
			}
			size := copy(slab[offset:end], packet)
			packets[n] = ReadPacket{Offset: offset, Size: size}
			tun.session.ReleaseReceivePacket(packet)
			tun.rate.update(uint64(size))
			n++
			offset += size + ReadPacketSpacing
			if offset >= end {
				return n, nil
			}
		case windows.ERROR_NO_MORE_ITEMS:
			if n > 0 {
				return n, nil
			}
			if !shouldSpin || uint64(nanotime()-start) >= spinloopDuration {
				if _, err := windows.WaitForSingleObject(tun.readWait, windows.INFINITE); err != nil {
					return 0, fmt.Errorf("Read wait failed: %w", err)
				}
				goto retry
			}
			procyield(1)
		case windows.ERROR_HANDLE_EOF:
			return n, os.ErrClosed
		case windows.ERROR_INVALID_DATA:
			return n, errors.New("Send ring corrupt")
		default:
			return n, fmt.Errorf("Read failed: %w", err)
		}
	}
	return n, nil
}

func (tun *NativeTun) Write(bufs [][]byte, offset int) (int, error) {
	tun.running.Add(1)
	defer tun.running.Done()
	if tun.close.Load() {
		return 0, os.ErrClosed
	}

	for i, buf := range bufs {
		packetSize := len(buf) - offset
		tun.rate.update(uint64(packetSize))

		packet, err := tun.session.AllocateSendPacket(packetSize)
		switch err {
		case nil:
			// TODO: Explore options to eliminate this copy.
			copy(packet, buf[offset:])
			tun.session.SendPacket(packet)
			continue
		case windows.ERROR_HANDLE_EOF:
			return i, os.ErrClosed
		case windows.ERROR_BUFFER_OVERFLOW:
			continue // Dropping when ring is full.
		default:
			return i, fmt.Errorf("Write failed: %w", err)
		}
	}
	return len(bufs), nil
}

// LUID returns Windows interface instance ID.
func (tun *NativeTun) LUID() uint64 {
	tun.running.Add(1)
	defer tun.running.Done()
	if tun.close.Load() {
		return 0
	}
	return tun.wt.LUID()
}

// RunningVersion returns the running version of the Wintun driver.
func (tun *NativeTun) RunningVersion() (version uint32, err error) {
	return wintun.RunningVersion()
}

func (rate *rateJuggler) update(packetLen uint64) {
	now := nanotime()
	total := rate.nextByteCount.Add(packetLen)
	period := uint64(now - rate.nextStartTime.Load())
	if period >= rateMeasurementGranularity {
		if !rate.changing.CompareAndSwap(false, true) {
			return
		}
		rate.nextStartTime.Store(now)
		rate.current.Store(total * uint64(time.Second/time.Nanosecond) / period)
		rate.nextByteCount.Store(0)
		rate.changing.Store(false)
	}
}
