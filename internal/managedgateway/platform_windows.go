// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

package managedgateway

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"

	"github.com/NVIDIA/NOCA/internal/winproc"
)

// Protected gateway keys are links into a memory-backed folder. Windows has no
// such folder and links need a privilege, so the key files stay on disk with an
// access list for the current user only, like the default on macOS.
var credentialStorageEnabled = func(string) bool { return false }

// Listening on all addresses, even for a moment, raises a firewall prompt.
const probeWildcardPort = false

// foreignUID marks a process of another user. os.Getuid returns -1 on Windows.
const foreignUID = -2

type mxcInspector struct{}

func windowsInspector() StateInspector { return mxcInspector{} }

// Services is empty: the gateway is a plain background process.
func (mxcInspector) Services(context.Context, string, int) ([]ServiceState, error) { return nil, nil }

func (mxcInspector) DatabaseUsers(_ context.Context, databasePath string) ([]int, error) {
	if strings.TrimSpace(databasePath) == "" {
		return nil, errors.New("database path is required for process inspection")
	}
	if _, err := os.Stat(databasePath); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	return winproc.FileUsers(databasePath)
}

func (mxcInspector) ListenerPIDs(_ context.Context, port int) ([]int, error) {
	if port < 1 || port > 65535 {
		return nil, nil
	}
	return winproc.ListenerPIDs(uint16(port))
}

func (mxcInspector) Process(pid int) (ProcessState, error) {
	if pid < 1 {
		return ProcessState{}, os.ErrNotExist
	}
	process, err := winproc.Inspect(pid)
	if errors.Is(err, winproc.ErrForeign) {
		return ProcessState{PID: pid, UID: foreignUID}, nil
	}
	if err != nil {
		return ProcessState{}, err
	}
	return ProcessState{PID: pid, UID: os.Getuid(), Executable: process.Executable, Environment: process.Environment}, nil
}

func (mxcInspector) ProcessAlive(pid int) bool { return pid > 0 && processAlive(pid) }

// gatewayVariables are the settings that Windows programs need to run. The
// gateway starts the sandboxes, so provider keys in the user's environment must
// not reach it.
var gatewayVariables = []string{
	"ALLUSERSPROFILE", "APPDATA", "COMPUTERNAME", "COMSPEC", "HOMEDRIVE", "HOMEPATH", "LOCALAPPDATA",
	"NUMBER_OF_PROCESSORS", "OS", "PATHEXT", "PROCESSOR_ARCHITECTURE", "PROGRAMDATA", "PROGRAMFILES",
	"PROGRAMFILES(X86)", "PUBLIC", "SYSTEMDRIVE", "SYSTEMROOT", "TEMP", "TMP", "USERDOMAIN", "USERNAME",
	"USERPROFILE", "WINDIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME",
}

func gatewayProcessEnvironment() []string {
	environment := []string{}
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if slices.Contains(gatewayVariables, strings.ToUpper(name)) {
			environment = append(environment, entry)
		}
	}
	root := os.Getenv("SYSTEMROOT")
	return append(environment, "PATH="+root+`\System32;`+root+`;`+root+`\System32\Wbem`)
}
