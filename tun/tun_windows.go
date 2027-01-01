/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package tun

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"
	_ "unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
)

const (
	rateMeasurementGranularity = uint64((time.Second / 2) / time.Nanosecond)
	spinloopRateThreshold      = 800000000 / 8                                   // 800mbps
	spinloopDuration           = uint64(time.Millisecond / 80 / time.Nanosecond) // ~1gbit/s
	wintunBatchSize            = 64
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
	forcedMTU atomic.Int32
	outSizes  []int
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
		wt:     wt,
		name:   ifname,
		handle: windows.InvalidHandle,
		events: make(chan Event, 10),
	}
	tun.forcedMTU.Store(int32(forcedMTU))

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
	var err error
	tun.closeOnce.Do(func() {
		tun.close.Store(true)
		windows.SetEvent(tun.readWait)
		tun.running.Wait()
		tun.session.End()
		if tun.wt != nil {
			tun.wt.Close()
		}
		close(tun.events)
	})
	return err
}

func (tun *NativeTun) MTU() (int, error) {
	return int(tun.forcedMTU.Load()), nil
}

// TODO: This is a temporary hack. We really need to be monitoring the interface in real time and adapting to MTU changes.
func (tun *NativeTun) ForceMTU(mtu int) {
	if tun.close.Load() {
		return
	}
	update := int(tun.forcedMTU.Swap(int32(mtu))) != mtu
	if update {
		tun.events <- EventMTUUpdate
	}
}

func (tun *NativeTun) BatchSize() int {
	return wintunBatchSize
}

// Note: Read() and Write() assume the caller comes only from a single thread; there's no locking.

func (tun *NativeTun) Read(slab []byte, packets []ReadPacket) (int, error) {
	tun.running.Add(1)
	defer tun.running.Done()
	if len(packets) == 0 || len(slab) < 2*ReadPacketSpacing {
		return 0, ErrTooManySegments
	}
retry:
	if tun.close.Load() {
		return 0, os.ErrClosed
	}
	start := nanotime()
	shouldSpin := tun.rate.current.Load() >= spinloopRateThreshold && uint64(start-tun.rate.nextStartTime.Load()) <= rateMeasurementGranularity*2
	for {
		if tun.close.Load() {
			return 0, os.ErrClosed
		}
		packet, err := tun.session.ReceivePacket()
		switch err {
		case nil:
			dst := slab[ReadPacketSpacing : len(slab)-ReadPacketSpacing]
			if len(packet) > len(dst) {
				tun.session.ReleaseReceivePacket(packet)
				return 0, ErrTooManySegments
			}
			n := copy(dst, packet)
			packets[0] = ReadPacket{
				Offset: ReadPacketSpacing,
				Size:   n,
			}
			tun.session.ReleaseReceivePacket(packet)

			count := 1
			totalBytes := uint64(n)
			maxPkts := min(len(packets), wintunBatchSize)
			minSlot := max(int(tun.forcedMTU.Load()), 1500)
			pos := ReadPacketSpacing + n + ReadPacketSpacing

			// Non-blocking drain of any additional packets already queued in the
			// Wintun ring buffer.
			var drainErr error
			for count < maxPkts && pos+minSlot+ReadPacketSpacing <= len(slab) {
				if tun.close.Load() {
					break
				}
				nextPkt, nextErr := tun.session.ReceivePacket()
				if nextErr != nil {
					switch nextErr {
					case windows.ERROR_NO_MORE_ITEMS:
					case windows.ERROR_HANDLE_EOF:
						drainErr = os.ErrClosed
					case windows.ERROR_INVALID_DATA:
						drainErr = errors.New("Send ring corrupt")
					default:
						drainErr = fmt.Errorf("Read failed: %w", nextErr)
					}
					break
				}
				avail := len(slab) - ReadPacketSpacing - pos
				if len(nextPkt) > avail {
					tun.session.ReleaseReceivePacket(nextPkt)
					break
				}
				nn := copy(slab[pos:len(slab)-ReadPacketSpacing], nextPkt)
				packets[count] = ReadPacket{
					Offset: pos,
					Size:   nn,
				}
				tun.session.ReleaseReceivePacket(nextPkt)
				totalBytes += uint64(nn)
				count++
				pos += nn + ReadPacketSpacing
			}

			tun.rate.update(totalBytes)
			return count, drainErr
		case windows.ERROR_NO_MORE_ITEMS:
			if !shouldSpin || uint64(nanotime()-start) >= spinloopDuration {
				windows.WaitForSingleObject(tun.readWait, windows.INFINITE)
				goto retry
			}
			procyield(1)
			continue
		case windows.ERROR_HANDLE_EOF:
			return 0, os.ErrClosed
		case windows.ERROR_INVALID_DATA:
			return 0, errors.New("Send ring corrupt")
		}
		return 0, fmt.Errorf("Read failed: %w", err)
	}
}

func (tun *NativeTun) Write(bufs [][]byte, offset int) (int, error) {
	tun.running.Add(1)
	defer tun.running.Done()
	if tun.close.Load() {
		return 0, os.ErrClosed
	}

	var totalBytes uint64
	for i, buf := range bufs {
		if offset < 0 || len(buf) < offset {
			if totalBytes > 0 {
				tun.rate.update(totalBytes)
			}
			return i, io.ErrShortBuffer
		}
		packetSize := len(buf) - offset
		totalBytes += uint64(packetSize)

		packet, err := tun.session.AllocateSendPacket(packetSize)
		switch err {
		case nil:
			// TODO: Explore options to eliminate this copy.
			copy(packet, buf[offset:])
			tun.session.SendPacket(packet)
			continue
		case windows.ERROR_HANDLE_EOF:
			if totalBytes > 0 {
				tun.rate.update(totalBytes)
			}
			return i, os.ErrClosed
		case windows.ERROR_BUFFER_OVERFLOW:
			continue // Dropping when ring is full.
		default:
			if totalBytes > 0 {
				tun.rate.update(totalBytes)
			}
			return i, fmt.Errorf("Write failed: %w", err)
		}
	}
	if totalBytes > 0 {
		tun.rate.update(totalBytes)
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
