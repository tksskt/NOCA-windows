// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
// Modified by The NOCA Windows port contributors, 2026.

package managedgateway

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

func terminateProcess(pid int) error {
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	defer func() { _ = p.Release() }()
	return p.Kill()
}
func configureStandaloneProcess(cmd *exec.Cmd) {
	// The hidden console keeps the gateway, and the console programs that it
	// starts, alive and invisible after the launching terminal closes.
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW | windows.CREATE_NEW_PROCESS_GROUP}
}
func processAlive(pid int) bool {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return errors.Is(err, windows.ERROR_ACCESS_DENIED)
	}
	defer func() { _ = windows.CloseHandle(handle) }()
	var code uint32
	return windows.GetExitCodeProcess(handle, &code) == nil && code == 259 // STILL_ACTIVE
}

// processRun tells two runs of a process apart, also when Windows gives the
// second one the same number. It is empty when the process is gone.
func processRun(pid int) string {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil || !processAlive(pid) {
		return ""
	}
	defer func() { _ = windows.CloseHandle(handle) }()
	var started, ended, kernel, user windows.Filetime
	if windows.GetProcessTimes(handle, &started, &ended, &kernel, &user) != nil {
		return ""
	}
	return fmt.Sprintf("%d-%d", pid, started.Nanoseconds())
}

func processFileUID(os.FileInfo) (int, error) {
	return 0, errors.New("inspect process UID: unsupported stat metadata")
}
