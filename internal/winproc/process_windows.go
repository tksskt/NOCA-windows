// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

package winproc

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ErrForeign reports a process that another user or the system owns.
var ErrForeign = errors.New("process belongs to another user")

// Process describes a running process of the current user.
type Process struct {
	Executable  string
	Environment map[string]string
}

// Inspect reads the program path and the start environment of a process. It
// returns os.ErrNotExist when the process is gone.
func Inspect(pid int) (Process, error) {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(pid))
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return Process{}, os.ErrNotExist
	}
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return Process{}, ErrForeign
	}
	if err != nil {
		return Process{}, fmt.Errorf("open process %d: %w", pid, err)
	}
	defer func() { _ = windows.CloseHandle(handle) }()
	if state, err := windows.WaitForSingleObject(handle, 0); err == nil && state == windows.WAIT_OBJECT_0 {
		return Process{}, os.ErrNotExist
	}
	if own, err := ownedByCurrentUser(handle); err != nil {
		return Process{}, fmt.Errorf("read owner of process %d: %w", pid, err)
	} else if !own {
		return Process{}, ErrForeign
	}
	executable, err := imagePath(handle)
	if err != nil {
		return Process{}, fmt.Errorf("read program of process %d: %w", pid, err)
	}
	environment, err := startEnvironment(pid)
	if err != nil {
		return Process{}, fmt.Errorf("read environment of process %d: %w", pid, err)
	}
	return Process{Executable: executable, Environment: environment}, nil
}

func ownedByCurrentUser(process windows.Handle) (bool, error) {
	var token windows.Token
	if err := windows.OpenProcessToken(process, windows.TOKEN_QUERY, &token); err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return false, nil
		}
		return false, err
	}
	defer func() { _ = token.Close() }()
	owner, err := token.GetTokenUser()
	if err != nil {
		return false, err
	}
	current, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false, err
	}
	return owner.User.Sid.Equals(current.User.Sid), nil
}

func imagePath(process windows.Handle) (string, error) {
	buffer := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(buffer))
	if err := windows.QueryFullProcessImageName(process, 0, &buffer[0], &size); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buffer[:size]), nil
}

// startEnvironment reads the environment block through the process environment
// block (PEB). Only a 64-bit reader can read a 64-bit process.
func startEnvironment(pid int) (map[string]string, error) {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, uint32(pid))
	if err != nil {
		return nil, err
	}
	defer func() { _ = windows.CloseHandle(handle) }()
	var basic windows.PROCESS_BASIC_INFORMATION
	if err := windows.NtQueryInformationProcess(handle, windows.ProcessBasicInformation, unsafe.Pointer(&basic), uint32(unsafe.Sizeof(basic)), nil); err != nil {
		return nil, err
	}
	var peb windows.PEB
	if err := readMemory(handle, uintptr(unsafe.Pointer(basic.PebBaseAddress)), unsafe.Pointer(&peb), unsafe.Sizeof(peb)); err != nil {
		return nil, err
	}
	var parameters windows.RTL_USER_PROCESS_PARAMETERS
	if err := readMemory(handle, uintptr(unsafe.Pointer(peb.ProcessParameters)), unsafe.Pointer(&parameters), unsafe.Sizeof(parameters)); err != nil {
		return nil, err
	}
	const maxBytes = 4 << 20
	size := parameters.EnvironmentSize
	if parameters.Environment == nil || size < 2 || size > maxBytes {
		return nil, errors.New("environment block has an unexpected size")
	}
	block := make([]uint16, size/2)
	if err := readMemory(handle, uintptr(parameters.Environment), unsafe.Pointer(&block[0]), uintptr(len(block)*2)); err != nil {
		return nil, err
	}
	environment := map[string]string{}
	for start := 0; start < len(block) && block[start] != 0; {
		end := start
		for end < len(block) && block[end] != 0 {
			end++
		}
		if key, value, ok := strings.Cut(windows.UTF16ToString(block[start:end]), "="); ok && key != "" {
			environment[strings.ToUpper(key)] = value
		}
		start = end + 1
	}
	return environment, nil
}

func readMemory(process windows.Handle, address uintptr, target unsafe.Pointer, size uintptr) error {
	var done uintptr
	if err := windows.ReadProcessMemory(process, address, (*byte)(target), size, &done); err != nil {
		return err
	}
	if done != size {
		return errors.New("short read of process memory")
	}
	return nil
}
