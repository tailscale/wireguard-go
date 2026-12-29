/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

//go:build darwin

package tun

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestNativeTunDarwinBatchReadWrite(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatalf("Socketpair: %v", err)
	}
	for _, fd := range fds {
		if err := unix.SetNonblock(fd, true); err != nil {
			unix.Close(fds[0])
			unix.Close(fds[1])
			t.Fatalf("SetNonblock: %v", err)
		}
	}

	txFile := os.NewFile(uintptr(fds[0]), "tx")
	rxFile := os.NewFile(uintptr(fds[1]), "rx")
	defer txFile.Close()
	defer rxFile.Close()

	txRC, err := txFile.SyscallConn()
	if err != nil {
		t.Fatalf("tx SyscallConn: %v", err)
	}
	rxRC, err := rxFile.SyscallConn()
	if err != nil {
		t.Fatalf("rx SyscallConn: %v", err)
	}

	txTun := &NativeTun{tunFile: txFile, rawConn: txRC, errors: make(chan error, 1)}
	rxTun := &NativeTun{tunFile: rxFile, rawConn: rxRC, errors: make(chan error, 1)}
	rxTun.mtu.Store(1500)

	if bs := rxTun.BatchSize(); bs < 16 {
		t.Fatalf("BatchSize() = %d, want >= 16", bs)
	}

	// Write a batch of 8 IPv4 and IPv6 packets via NativeTun.Write.
	const count = 8
	const offset = 16
	bufs := make([][]byte, count)
	for i := range count {
		b := make([]byte, offset+64+i)
		if i%2 == 0 {
			b[offset] = 0x45 // IPv4
		} else {
			b[offset] = 0x60 // IPv6
		}
		b[offset+1] = byte(i + 1)
		b[len(b)-1] = byte(0xF0 + i)
		bufs[i] = b
	}

	wn, err := txTun.Write(bufs, offset)
	if err != nil || wn != count {
		t.Fatalf("Write() = (%d, %v), want (%d, nil)", wn, err, count)
	}

	slab := make([]byte, 64*1024)
	packets := make([]ReadPacket, rxTun.BatchSize())
	rn, err := rxTun.Read(slab, packets)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if rn != count {
		t.Fatalf("Read returned %d packets, want %d (batch drain)", rn, count)
	}

	wantOffset := ReadPacketSpacing
	for i := range rn {
		p := packets[i]
		if p.Offset != wantOffset {
			t.Fatalf("pkt %d offset = %d, want %d", i, p.Offset, wantOffset)
		}
		wantSize := 64 + i
		if p.Size != wantSize {
			t.Fatalf("pkt %d size = %d, want %d", i, p.Size, wantSize)
		}
		pkt := slab[p.Offset : p.Offset+p.Size]
		if pkt[1] != byte(i+1) || pkt[len(pkt)-1] != byte(0xF0+i) {
			t.Fatalf("pkt %d corrupted payload", i)
		}
		wantOffset = p.Offset + p.Size + ReadPacketSpacing
	}
}
