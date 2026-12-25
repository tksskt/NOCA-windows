// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

package router

import (
	"errors"
	"fmt"
	"strconv"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/NVIDIA/NOCA/internal/winproc"
)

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
	pids, err := winproc.ListenerPIDs(uint16(number))
	if err != nil {
		return 0, err
	}
	return singleListener(port, pids)
}
