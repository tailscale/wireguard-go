/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package tun

import (
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	utunControlName    = "com.apple.net.utun_control"
	darwinTUNBatchSize = 32
	iosTUNBatchSize    = 16
)

type NativeTun struct {
	name        string
	tunFile     *os.File
	rawConn     syscall.RawConn
	mtu         atomic.Int32
	events      chan Event
	errors      chan error
	routeSocket int
	closeOnce   sync.Once
}

func (tun *NativeTun) routineRouteListener(tunIfindex int) {
	var (
		statusUp  bool
		statusMTU int
	)

	defer close(tun.events)

	data := make([]byte, os.Getpagesize())
	for {
	retry:
		n, err := unix.Read(tun.routeSocket, data)
		if err != nil {
			if errno, ok := err.(unix.Errno); ok && errno == unix.EINTR {
				goto retry
			}
			tun.errors <- err
			return
		}

		if n < 28 {
			continue
		}

		if data[3 /* ifm_type */] != unix.RTM_IFINFO {
			continue
		}
		ifindex := int(*(*uint16)(unsafe.Pointer(&data[12 /* ifm_index */])))
		if ifindex != tunIfindex {
			continue
		}

		flags := int(*(*uint32)(unsafe.Pointer(&data[8 /* ifm_flags */])))

		// Up / Down event
		up := (flags & syscall.IFF_UP) != 0
		if up != statusUp && up {
			tun.events <- EventUp
		}
		if up != statusUp && !up {
			tun.events <- EventDown
		}
		statusUp = up

		mtu := int(*(*uint32)(unsafe.Pointer(&data[24 /* ifm_data.ifi_mtu */])))

		// MTU changes
		if mtu != statusMTU {
			tun.mtu.Store(int32(mtu))
			tun.events <- EventMTUUpdate
		}
		statusMTU = mtu
	}
}

func CreateTUN(name string, mtu int, _ ...Option) (Device, error) {
	ifIndex := -1
	if name != "utun" {
		_, err := fmt.Sscanf(name, "utun%d", &ifIndex)
		if err != nil || ifIndex < 0 {
			return nil, fmt.Errorf("Interface name must be utun[0-9]*")
		}
	}

	fd, err := socketCloexec(unix.AF_SYSTEM, unix.SOCK_DGRAM, 2)
	if err != nil {
		return nil, err
	}

	ctlInfo := &unix.CtlInfo{}
	copy(ctlInfo.Name[:], []byte(utunControlName))
	err = unix.IoctlCtlInfo(fd, ctlInfo)
	if err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("IoctlGetCtlInfo: %w", err)
	}

	sc := &unix.SockaddrCtl{
		ID:   ctlInfo.Id,
		Unit: uint32(ifIndex) + 1,
	}

	err = unix.Connect(fd, sc)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}

	err = unix.SetNonblock(fd, true)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	tun, err := CreateTUNFromFile(os.NewFile(uintptr(fd), ""), mtu)

	if err == nil && name == "utun" {
		fname := os.Getenv("WG_TUN_NAME_FILE")
		if fname != "" {
			os.WriteFile(fname, []byte(tun.(*NativeTun).name+"\n"), 0o400)
		}
	}

	return tun, err
}

func CreateTUNFromFiles(files []*os.File, mtu int) (Device, error) {
	return createTUNFromFilesNoMQ(files, mtu)
}

func CreateTUNFromFile(file *os.File, mtu int) (Device, error) {
	tun := &NativeTun{
		tunFile: file,
		events:  make(chan Event, 10),
		errors:  make(chan error, 5),
	}
	if rc, err := file.SyscallConn(); err == nil {
		tun.rawConn = rc
	}
	if mtu > 0 {
		tun.mtu.Store(int32(mtu))
	}

	name, err := tun.Name()
	if err != nil {
		tun.tunFile.Close()
		return nil, err
	}

	tunIfindex, err := func() (int, error) {
		iface, err := net.InterfaceByName(name)
		if err != nil {
			return -1, err
		}
		return iface.Index, nil
	}()
	if err != nil {
		tun.tunFile.Close()
		return nil, err
	}

	tun.routeSocket, err = socketCloexec(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		tun.tunFile.Close()
		return nil, err
	}

	go tun.routineRouteListener(tunIfindex)

	if mtu > 0 {
		err = tun.setMTU(mtu)
		if err != nil {
			tun.Close()
			return nil, err
		}
	} else if curMTU, err := tun.MTU(); err == nil && curMTU > 0 {
		tun.mtu.Store(int32(curMTU))
	}

	return tun, nil
}

func (tun *NativeTun) Name() (string, error) {
	var err error
	tun.operateOnFd(func(fd uintptr) {
		tun.name, err = unix.GetsockoptString(
			int(fd),
			2, /* #define SYSPROTO_CONTROL 2 */
			2, /* #define UTUN_OPT_IFNAME 2 */
		)
	})

	if err != nil {
		return "", fmt.Errorf("GetSockoptString: %w", err)
	}

	return tun.name, nil
}

func (tun *NativeTun) File() *os.File {
	return tun.tunFile
}

func (tun *NativeTun) Events() <-chan Event {
	return tun.events
}

func (tun *NativeTun) Read(slab []byte, packets []ReadPacket) (int, error) {
	select {
	case err := <-tun.errors:
		return 0, err
	default:
	}

	if len(packets) == 0 || len(slab) < 2*ReadPacketSpacing {
		return 0, io.ErrShortBuffer
	}

	if tun.rawConn == nil {
		buf := slab[ReadPacketSpacing-4 : len(slab)-ReadPacketSpacing]
		n, err := tun.tunFile.Read(buf)
		if n < 4 {
			return 0, err
		}
		packets[0].Offset = ReadPacketSpacing
		packets[0].Size = n - 4
		return 1, err
	}

	maxPkts := min(len(packets), tun.BatchSize())
	minSlot := max(int(tun.mtu.Load()), 1500) + 4

	var (
		count   int
		readErr error
	)
	rcErr := tun.rawConn.Read(func(fd uintptr) bool {
		// Packet 0: wait via netpoller if no packet is queued yet.
		for {
			buf := slab[ReadPacketSpacing-4 : len(slab)-ReadPacketSpacing]
			n, err := unix.Read(int(fd), buf)
			if err == unix.EINTR {
				continue
			}
			if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
				return false
			}
			if err != nil {
				readErr = err
				return true
			}
			if n == 0 {
				readErr = io.EOF
				return true
			}
			if n < 4 {
				return true
			}
			packets[0] = ReadPacket{
				Offset: ReadPacketSpacing,
				Size:   n - 4,
			}
			count = 1
			break
		}

		// Drain any additional already-queued packets without blocking.
		pos := ReadPacketSpacing + packets[0].Size + ReadPacketSpacing
		for count < maxPkts && pos+minSlot+ReadPacketSpacing <= len(slab) {
			buf := slab[pos-4 : len(slab)-ReadPacketSpacing]
			n, err := unix.Read(int(fd), buf)
			if err == unix.EINTR {
				continue
			}
			if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
				break
			}
			if err != nil {
				readErr = err
				break
			}
			if n == 0 {
				readErr = io.EOF
				break
			}
			if n < 4 {
				break
			}
			packets[count] = ReadPacket{
				Offset: pos,
				Size:   n - 4,
			}
			count++
			pos += (n - 4) + ReadPacketSpacing
		}
		return true
	})
	if rcErr != nil {
		return count, rcErr
	}
	return count, readErr
}

func (tun *NativeTun) Write(bufs [][]byte, offset int) (int, error) {
	if offset < 4 {
		return 0, io.ErrShortBuffer
	}
	if len(bufs) == 0 {
		return 0, nil
	}

	if tun.rawConn == nil {
		for i, buf := range bufs {
			if len(buf) <= offset {
				return i, io.ErrShortBuffer
			}
			buf = buf[offset-4:]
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

	written := 0
	var writeErr error
	rcErr := tun.rawConn.Write(func(fd uintptr) bool {
		for written < len(bufs) {
			if len(bufs[written]) <= offset {
				writeErr = io.ErrShortBuffer
				return true
			}
			buf := bufs[written][offset-4:]
			buf[0] = 0x00
			buf[1] = 0x00
			buf[2] = 0x00
			switch buf[4] >> 4 {
			case 4:
				buf[3] = unix.AF_INET
			case 6:
				buf[3] = unix.AF_INET6
			default:
				writeErr = unix.EAFNOSUPPORT
				return true
			}
			_, err := unix.Write(int(fd), buf)
			if err == unix.EINTR {
				continue
			}
			if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
				return false
			}
			if err != nil {
				writeErr = err
				return true
			}
			written++
		}
		return true
	})
	if rcErr != nil {
		return written, rcErr
	}
	return written, writeErr
}

func (tun *NativeTun) Close() error {
	var err1, err2 error
	tun.closeOnce.Do(func() {
		err1 = tun.tunFile.Close()
		if tun.routeSocket != -1 {
			unix.Shutdown(tun.routeSocket, unix.SHUT_RDWR)
			err2 = unix.Close(tun.routeSocket)
		} else if tun.events != nil {
			close(tun.events)
		}
	})
	if err1 != nil {
		return err1
	}
	return err2
}

func (tun *NativeTun) setMTU(n int) error {
	fd, err := socketCloexec(
		unix.AF_INET,
		unix.SOCK_DGRAM,
		0,
	)
	if err != nil {
		return err
	}

	defer unix.Close(fd)

	var ifr unix.IfreqMTU
	copy(ifr.Name[:], tun.name)
	ifr.MTU = int32(n)
	err = unix.IoctlSetIfreqMTU(fd, &ifr)
	if err != nil {
		return fmt.Errorf("failed to set MTU on %s: %w", tun.name, err)
	}
	tun.mtu.Store(int32(n))

	return nil
}

func (tun *NativeTun) MTU() (int, error) {
	fd, err := socketCloexec(
		unix.AF_INET,
		unix.SOCK_DGRAM,
		0,
	)
	if err != nil {
		return 0, err
	}

	defer unix.Close(fd)

	ifr, err := unix.IoctlGetIfreqMTU(fd, tun.name)
	if err != nil {
		return 0, fmt.Errorf("failed to get MTU on %s: %w", tun.name, err)
	}

	return int(ifr.MTU), nil
}

func (tun *NativeTun) BatchSize() int {
	if runtime.GOOS == "ios" {
		return iosTUNBatchSize
	}
	return darwinTUNBatchSize
}

func socketCloexec(family, sotype, proto int) (fd int, err error) {
	// See go/src/net/sys_cloexec.go for background.
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()

	fd, err = unix.Socket(family, sotype, proto)
	if err == nil {
		unix.CloseOnExec(fd)
	}
	return
}
