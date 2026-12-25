// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
// Modified by The NOCA Windows port contributors, 2026.

//go:build unix

package router

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	"github.com/NVIDIA/NOCA/internal/systemcmd"
)

// Keep the daemon alive when the launching terminal or CLI session exits.
func routerProcessAttributes() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setsid: true}
}

// ListenerHint is a command that shows which process owns a port.
func ListenerHint(port string) string { return "lsof -ti :" + port }

// StopRequests has no extra channel on Unix, where SIGTERM asks for a stop.
func StopRequests() (<-chan struct{}, func(), error) { return nil, func() {}, nil }

func processAlive(pid int) bool {
	proc, err := os.FindProcess(pid)
	return err == nil && proc.Signal(syscall.Signal(0)) == nil
}

func requestStop(pid int) error {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return proc.Signal(syscall.SIGTERM)
}

func forceStop(pid int) error {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return proc.Signal(syscall.SIGKILL)
}

// listenerPID uses lsof with -sTCP:LISTEN to exclude clients that happen to
// have connections involving this port number.
func listenerPID(port string) (int, error) {
	// -t: terse (PIDs only), -i :port: match port, -sTCP:LISTEN: LISTEN state only.
	lsofPath, err := systemcmd.LSOFPath()
	if err != nil {
		return 0, err
	}
	out, err := exec.Command(lsofPath, "-t", "-i", ":"+port, "-sTCP:LISTEN").Output()
	if err != nil {
		return 0, err
	}
	pids := []int{}
	for _, field := range strings.Fields(string(out)) {
		pid, err := strconv.Atoi(field)
		if err != nil {
			return 0, fmt.Errorf("parse listener pid: %w", err)
		}
		pids = append(pids, pid)
	}
	return singleListener(port, pids)
}
