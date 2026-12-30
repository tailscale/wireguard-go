/* SPDX-License-Identifier: MIT
 *
 * Copyright (c) Tailscale Inc & contributors
 */

//go:build linux

package tun

import (
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"
)

// TestCreateUnmonitoredTUNFromFDWithoutName exercises the nameless-fd
// constructor on a socketpair, which like a framework-provided vNIC fd does
// not answer TUNGETIFF.
func TestCreateUnmonitoredTUNFromFDWithoutName(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	defer unix.Close(fds[1]) // peer end; fds[0] is owned by the Device

	dev, err := CreateUnmonitoredTUNFromFDWithoutName(fds[0], "ohos-vnic")
	if err != nil {
		t.Fatalf("CreateUnmonitoredTUNFromFDWithoutName: %v", err)
	}
	defer dev.Close()

	got, err := dev.Name()
	if err != nil {
		t.Fatalf("Name: %v", err)
	}
	if got != "ohos-vnic" {
		t.Errorf("Name() = %q, want %q (TUNGETIFF must not be attempted)", got, "ohos-vnic")
	}
	if dev.BatchSize() != 1 {
		t.Errorf("BatchSize() = %d, want 1", dev.BatchSize())
	}

	// A packet written to the peer end must come out of dev.Read as a raw IP
	// packet with no header manipulation.
	payload := []byte{0x45, 0, 0, 20} // minimal IPv4 header start
	binary.BigEndian.PutUint16(payload[2:], 20)
	if _, err := unix.Write(fds[1], payload); err != nil {
		t.Fatalf("write to peer: %v", err)
	}
	slab := make([]byte, 4096)
	packets := make([]ReadPacket, dev.BatchSize())
	n, err := dev.Read(slab, packets)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if n != 1 {
		t.Fatalf("Read returned %d packets, want 1", n)
	}
	p := packets[0]
	if p.Size != len(payload) {
		t.Errorf("packet size = %d, want %d", p.Size, len(payload))
	}
	if got := slab[p.Offset : p.Offset+p.Size]; string(got) != string(payload) {
		t.Errorf("packet payload = %x, want %x", got, payload)
	}
}

func TestCreateUnmonitoredTUNFromFDWithoutNameBadName(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])

	if _, err := CreateUnmonitoredTUNFromFDWithoutName(fds[0], ""); err == nil {
		t.Error("empty name: expected error, got nil")
	}
	long := make([]byte, unix.IFNAMSIZ+1)
	for i := range long {
		long[i] = 'a'
	}
	if _, err := CreateUnmonitoredTUNFromFDWithoutName(fds[0], string(long)); err == nil {
		t.Error("over-length name: expected error, got nil")
	}
}
