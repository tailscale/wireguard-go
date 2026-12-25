/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package tun

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// These ioctl constants come from NetBSD <net/if_tun.h>.
const (
	_TUNSIFHEAD = 0x80047442 // _IOW('t', 66, int)
	_TUNSIFMODE = 0x80047458 // _IOW('t', 88, int)
)

// ifreqMTU matches NetBSD's struct ifreq (144 bytes) for SIOC{G,S}IFMTU.
type ifreqMTU struct {
	Name [unix.IFNAMSIZ]byte
	MTU  int32
	_    [124]byte
}

type NativeTun struct {
	name        string
	tunFile     *os.File
	events      chan Event
	errors      chan error
	ready       chan struct{}
	closed      chan struct{}
	routeSocket int
	closeOnce   sync.Once
}

func (tun *NativeTun) signalReady() {
	select {
	case tun.ready <- struct{}{}:
	default:
	}
}

func (tun *NativeTun) routineRouteListener(tunIfindex int) {
	var (
		statusUp  bool
		statusMTU int
	)

	defer close(tun.events)

	check := func() bool {
		iface, err := net.InterfaceByIndex(tunIfindex)
		if err != nil {
			select {
			case <-tun.closed:
			default:
				tun.errors <- err
			}
			return true
		}

		// Emit an up or down event when interface status changes.
		up := (iface.Flags & net.FlagUp) != 0
		if up != statusUp && up {
			tun.events <- EventUp
		}
		if up != statusUp && !up {
			tun.events <- EventDown
		}
		statusUp = up

		// Emit an MTU update event when the interface MTU changes.
		if iface.MTU != statusMTU {
			tun.events <- EventMTUUpdate
		}
		statusMTU = iface.MTU
		return false
	}

	if check() {
		return
	}

	data := make([]byte, os.Getpagesize())
	for {
		n, err := unix.Read(tun.routeSocket, data)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			select {
			case <-tun.closed:
			default:
				tun.errors <- err
			}
			return
		}

		if n < 6 {
			continue
		}

		switch data[3 /* type */] {
		case unix.RTM_IFINFO:
			if n < 14 {
				continue
			}
			ifindex := int(*(*uint16)(unsafe.Pointer(&data[12 /* ifm_index */])))
			if ifindex != tunIfindex {
				continue
			}
			tun.signalReady()
			if check() {
				return
			}
		case unix.RTM_NEWADDR:
			ifindex := int(*(*uint16)(unsafe.Pointer(&data[4 /* ifam_index */])))
			if ifindex != tunIfindex {
				continue
			}
			tun.signalReady()
		}
	}
}

func tunDestroy(name string) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)

	var ifr [144]byte
	copy(ifr[:unix.IFNAMSIZ], name)
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.SIOCIFDESTROY), uintptr(unsafe.Pointer(&ifr[0])))
	if errno != 0 && errno != unix.ENXIO {
		return fmt.Errorf("failed to destroy interface %s: %w", name, errno)
	}
	return nil
}

func CreateTUN(name string, mtu int, _ ...Option) (Device, error) {
	ifIndex := -1
	if name != "tun" {
		_, err := fmt.Sscanf(name, "tun%d", &ifIndex)
		if err != nil || ifIndex < 0 || fmt.Sprintf("tun%d", ifIndex) != name {
			return nil, fmt.Errorf("Interface name must be tun[0-9]*")
		}
	}

	var tunfile *os.File
	var err error

	if ifIndex != -1 {
		tunfile, err = os.OpenFile(fmt.Sprintf("/dev/tun%d", ifIndex), unix.O_RDWR|unix.O_CLOEXEC, 0)
	} else {
		for ifIndex = 0; ifIndex < 256; ifIndex++ {
			tunfile, err = os.OpenFile(fmt.Sprintf("/dev/tun%d", ifIndex), unix.O_RDWR|unix.O_CLOEXEC, 0)
			if err == nil || !errors.Is(err, syscall.EBUSY) {
				break
			}
		}
	}
	if err != nil {
		return nil, err
	}

	dev, err := CreateTUNFromFile(tunfile, mtu)
	if err == nil && name == "tun" {
		fname := os.Getenv("WG_TUN_NAME_FILE")
		if fname != "" {
			os.WriteFile(fname, []byte(dev.(*NativeTun).name+"\n"), 0o400)
		}
	}
	return dev, err
}

func CreateTUNFromFiles(files []*os.File, mtu int) (Device, error) {
	return createTUNFromFilesNoMQ(files, mtu)
}

func CreateTUNFromFile(file *os.File, mtu int) (Device, error) {
	tun := &NativeTun{
		tunFile:     file,
		events:      make(chan Event, 10),
		errors:      make(chan error, 1),
		ready:       make(chan struct{}, 1),
		closed:      make(chan struct{}),
		routeSocket: -1,
	}

	name, err := tun.Name()
	if err != nil {
		tun.tunFile.Close()
		return nil, err
	}

	// Enable multi-AF mode so every packet has a 4-byte network-byte-order
	// address family header (needed for IPv6 support).
	var errno syscall.Errno
	ifhead := int32(1)
	tun.operateOnFd(func(fd uintptr) {
		_, _, errno = unix.Syscall(unix.SYS_IOCTL, fd, _TUNSIFHEAD, uintptr(unsafe.Pointer(&ifhead)))
	})
	if errno != 0 {
		tun.tunFile.Close()
		return nil, fmt.Errorf("unable to put %s into IFHEAD mode: %w", name, errno)
	}

	// Switch out of POINTOPOINT mode so interface addresses do not require a
	// peer destination address. TUNSIFMODE returns EBUSY if the interface is
	// already up (e.g. pre-configured fd passed to CreateTUNFromFile).
	ifmode := int32(unix.IFF_BROADCAST | unix.IFF_MULTICAST)
	tun.operateOnFd(func(fd uintptr) {
		_, _, errno = unix.Syscall(unix.SYS_IOCTL, fd, _TUNSIFMODE, uintptr(unsafe.Pointer(&ifmode)))
	})
	if errno != 0 && errno != unix.EBUSY {
		tun.tunFile.Close()
		return nil, fmt.Errorf("unable to put %s into IFF_BROADCAST mode: %w", name, errno)
	}

	iface, err := net.InterfaceByName(name)
	if err != nil {
		tun.tunFile.Close()
		return nil, err
	}
	tunIfindex := iface.Index

	tun.routeSocket, err = unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.AF_UNSPEC)
	if err != nil {
		tun.tunFile.Close()
		return nil, err
	}

	go tun.routineRouteListener(tunIfindex)

	currentMTU, err := tun.MTU()
	if err != nil || currentMTU != mtu {
		err = tun.setMTU(mtu)
		if err != nil {
			tun.Close()
			return nil, err
		}
	}

	return tun, nil
}

func (tun *NativeTun) Name() (string, error) {
	gostat, err := tun.tunFile.Stat()
	if err != nil {
		tun.name = ""
		return "", err
	}
	stat := gostat.Sys().(*syscall.Stat_t)
	tun.name = fmt.Sprintf("tun%d", unix.Minor(uint64(stat.Rdev)))
	return tun.name, nil
}

func (tun *NativeTun) File() *os.File {
	return tun.tunFile
}

func (tun *NativeTun) Events() <-chan Event {
	return tun.events
}

func (tun *NativeTun) Read(slab []byte, packets []ReadPacket) (int, error) {
	for {
		select {
		case err := <-tun.errors:
			return 0, err
		case <-tun.closed:
			return 0, os.ErrClosed
		default:
		}

		buf := slab[ReadPacketSpacing-4 : len(slab)-ReadPacketSpacing]
		n, err := tun.tunFile.Read(buf)
		if errors.Is(err, syscall.EHOSTDOWN) {
			// NetBSD tun(4) returns EHOSTDOWN from read until an address has
			// been configured on the interface. Wait for an interface/address
			// change event or a short poll interval before retrying.
			timer := time.NewTimer(100 * time.Millisecond)
			select {
			case err := <-tun.errors:
				timer.Stop()
				return 0, err
			case <-tun.closed:
				timer.Stop()
				return 0, os.ErrClosed
			case <-tun.ready:
				timer.Stop()
			case <-timer.C:
			}
			continue
		}
		if n < 4 {
			return 0, err
		}
		packets[0].Offset = ReadPacketSpacing
		packets[0].Size = n - 4
		return 1, err
	}
}

func (tun *NativeTun) Write(bufs [][]byte, offset int) (int, error) {
	if offset < 4 {
		return 0, io.ErrShortBuffer
	}
	for i, buf := range bufs {
		buf = buf[offset-4:]
		if len(buf) < 5 {
			return i, io.ErrShortBuffer
		}
		buf[0] = 0x00
		buf[1] = 0x00
		buf[2] = 0x00
		switch buf[4] >> 4 {
		case 4:
			buf[3] = unix.AF_INET
		case 6:
			buf[3] = unix.AF_INET6
		default:
			return i, unix.EAFNOSUPPORT
		}
		if _, err := tun.tunFile.Write(buf); err != nil {
			return i, err
		}
	}
	return len(bufs), nil
}

func (tun *NativeTun) Close() error {
	var err1, err2, err3 error
	tun.closeOnce.Do(func() {
		close(tun.closed)
		err1 = tun.tunFile.Close()
		if tun.name != "" {
			err2 = tunDestroy(tun.name)
		}
		if tun.routeSocket != -1 {
			unix.Shutdown(tun.routeSocket, unix.SHUT_RDWR)
			err3 = unix.Close(tun.routeSocket)
			tun.routeSocket = -1
		} else if tun.events != nil {
			close(tun.events)
		}
	})
	if err1 != nil {
		return err1
	}
	if err2 != nil {
		return err2
	}
	return err3
}

func (tun *NativeTun) setMTU(n int) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)

	var ifr ifreqMTU
	copy(ifr.Name[:], tun.name)
	ifr.MTU = int32(n)

	_, _, errno := unix.Syscall(
		unix.SYS_IOCTL,
		uintptr(fd),
		uintptr(unix.SIOCSIFMTU),
		uintptr(unsafe.Pointer(&ifr)),
	)
	if errno != 0 {
		return fmt.Errorf("failed to set MTU on %s: %w", tun.name, errno)
	}
	return nil
}

func (tun *NativeTun) MTU() (int, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)

	var ifr ifreqMTU
	copy(ifr.Name[:], tun.name)

	_, _, errno := unix.Syscall(
		unix.SYS_IOCTL,
		uintptr(fd),
		uintptr(unix.SIOCGIFMTU),
		uintptr(unsafe.Pointer(&ifr)),
	)
	if errno != 0 {
		return 0, fmt.Errorf("failed to get MTU on %s: %w", tun.name, errno)
	}
	return int(ifr.MTU), nil
}

func (tun *NativeTun) BatchSize() int {
	return 1
}
