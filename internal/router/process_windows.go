// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

package router

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procGetExtendedTCPTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

// Keep the daemon alive when the launching console closes. It gets no console,
// so console control events cannot reach it either.
func routerProcessAttributes() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP,
		HideWindow:    true,
	}
}

// ListenerHint is a command that shows which process owns a port.
func ListenerHint(port string) string {
	return "Get-NetTCPConnection -State Listen -LocalPort " + port + " | Select-Object OwningProcess"
}

func stopEventName(pid int) (*uint16, error) {
	return windows.UTF16PtrFromString(`Local\noca-router-stop-` + strconv.Itoa(pid))
}

// StopRequests returns a channel that closes when another noca process of the
// same user asks this router to finish. Windows cannot deliver SIGTERM, so a
// named event takes its place. The returned function releases the event.
func StopRequests() (<-chan struct{}, func(), error) {
	name, err := stopEventName(windows.Getpid())
	if err != nil {
		return nil, nil, err
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, nil, fmt.Errorf("read current user: %w", err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		return nil, nil, fmt.Errorf("protect stop event: %w", err)
	}
	attributes := &windows.SecurityAttributes{SecurityDescriptor: sd}
	attributes.Length = uint32(unsafe.Sizeof(*attributes))
	event, err := windows.CreateEvent(attributes, 1, 0, name)
	if err != nil {
		// An event that already exists has somebody else's access list.
		if event != 0 {
			_ = windows.CloseHandle(event)
		}
		return nil, nil, fmt.Errorf("create stop event: %w", err)
	}
	requested, finished := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		if state, err := windows.WaitForSingleObject(event, windows.INFINITE); err == nil && state == windows.WAIT_OBJECT_0 {
			close(requested)
		}
	}()
	var once sync.Once
	release := func() {
		once.Do(func() {
			_ = windows.SetEvent(event) // Ends the waiting goroutine.
			<-finished
			_ = windows.CloseHandle(event)
		})
	}
	return requested, release, nil
}

func processAlive(pid int) bool {
	handle, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return errors.Is(err, windows.ERROR_ACCESS_DENIED)
	}
	defer func() { _ = windows.CloseHandle(handle) }()
	state, err := windows.WaitForSingleObject(handle, 0)
	return err == nil && state == uint32(windows.WAIT_TIMEOUT)
}

func requestStop(pid int) error {
	name, err := stopEventName(pid)
	if err != nil {
		return err
	}
	event, err := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, name)
	if err != nil {
		// Without the event the router cannot finish by itself.
		return forceStop(pid)
	}
	defer func() { _ = windows.CloseHandle(event) }()
	return windows.SetEvent(event)
}

func forceStop(pid int) error {
	handle, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(handle) }()
	if err := windows.TerminateProcess(handle, 1); err != nil {
		return err
	}
	_, err = windows.WaitForSingleObject(handle, 2000)
	return err
}

// listenerPID reads the owner of a listening TCP port from the system table.
func listenerPID(port string) (int, error) {
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return 0, fmt.Errorf("parse router port: %w", err)
	}
	// Row sizes and offsets of MIB_TCPROW_OWNER_PID and MIB_TCP6ROW_OWNER_PID.
	pids, err := tablePIDs(windows.AF_INET, 24, 8, 20, uint16(number))
	if err != nil {
		return 0, err
	}
	pids6, err := tablePIDs(windows.AF_INET6, 56, 20, 52, uint16(number))
	if err != nil {
		return 0, err
	}
	return singleListener(port, append(pids, pids6...))
}

func tablePIDs(family, rowSize, portOffset, pidOffset uint32, port uint16) ([]int, error) {
	const ownerPIDListener = 3 // TCP_TABLE_OWNER_PID_LISTENER
	size := uint32(16 * 1024)
	for range 5 { // The table can grow between two calls.
		buffer := make([]byte, size)
		code, _, _ := procGetExtendedTCPTable.Call(uintptr(unsafe.Pointer(&buffer[0])), uintptr(unsafe.Pointer(&size)),
			0, uintptr(family), ownerPIDListener, 0)
		if windows.Errno(code) == windows.ERROR_INSUFFICIENT_BUFFER {
			continue
		}
		if code != 0 {
			return nil, fmt.Errorf("read TCP listener table: %w", windows.Errno(code))
		}
		count := binary.LittleEndian.Uint32(buffer)
		if uint64(4)+uint64(count)*uint64(rowSize) > uint64(len(buffer)) {
			return nil, errors.New("read TCP listener table: truncated result")
		}
		pids := []int{}
		for i := range count {
			row := buffer[4+i*rowSize:]
			// The port is stored in network byte order in the first two bytes.
			if binary.BigEndian.Uint16(row[portOffset:]) == port {
				pids = append(pids, int(binary.LittleEndian.Uint32(row[pidOffset:])))
			}
		}
		return pids, nil
	}
	return nil, errors.New("read TCP listener table: size kept changing")
}
