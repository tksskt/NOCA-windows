// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

package winproc

import (
	"errors"
	"fmt"
	"slices"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	restartManager          = windows.NewLazySystemDLL("rstrtmgr.dll")
	procRmStartSession      = restartManager.NewProc("RmStartSession")
	procRmRegisterResources = restartManager.NewProc("RmRegisterResources")
	procRmGetList           = restartManager.NewProc("RmGetList")
	procRmEndSession        = restartManager.NewProc("RmEndSession")
)

// rmProcessInfo mirrors RM_PROCESS_INFO.
type rmProcessInfo struct {
	PID              uint32
	StartTime        windows.Filetime
	AppName          [256]uint16
	ServiceShortName [64]uint16
	ApplicationType  uint32
	AppStatus        uint32
	TSSessionID      uint32
	Restartable      int32
}

// FileUsers returns the processes that have path open. It asks the Restart
// Manager, which installers use for the same question; nothing is restarted.
func FileUsers(path string) ([]int, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	var session uint32
	var key [33]uint16
	if code, _, _ := procRmStartSession.Call(uintptr(unsafe.Pointer(&session)), 0, uintptr(unsafe.Pointer(&key[0]))); code != 0 {
		return nil, fmt.Errorf("start file user query: %w", windows.Errno(code))
	}
	defer func() { _, _, _ = procRmEndSession.Call(uintptr(session)) }()
	if code, _, _ := procRmRegisterResources.Call(uintptr(session), 1, uintptr(unsafe.Pointer(&name)), 0, 0, 0, 0); code != 0 {
		return nil, fmt.Errorf("register file for user query: %w", windows.Errno(code))
	}
	capacity := uint32(8)
	for range 5 { // Processes can start between two calls.
		found := make([]rmProcessInfo, capacity)
		var needed, reasons uint32
		count := capacity
		code, _, _ := procRmGetList.Call(uintptr(session), uintptr(unsafe.Pointer(&needed)), uintptr(unsafe.Pointer(&count)),
			uintptr(unsafe.Pointer(&found[0])), uintptr(unsafe.Pointer(&reasons)))
		if windows.Errno(code) == windows.ERROR_MORE_DATA {
			capacity = needed + 4
			continue
		}
		if code != 0 {
			return nil, fmt.Errorf("list file users: %w", windows.Errno(code))
		}
		pids := []int{}
		for _, info := range found[:count] {
			pids = append(pids, int(info.PID))
		}
		slices.Sort(pids)
		return slices.Compact(pids), nil
	}
	return nil, errors.New("list file users: result kept changing")
}
