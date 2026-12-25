// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

package managedgateway

import (
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/NVIDIA/NOCA/internal/hostfs"
)

// Windows gateways run sandboxes as host processes that Microsoft MXC confines.
// They have no Docker daemon, container images or service manager.
const (
	computeDriverMXC  = "mxc"
	standaloneManager = "standalone"
	loopbackAddress   = "127.0.0.1"

	mxcProgram      = "wxc-exec.exe"
	boundaryProgram = "openshell-windows-sandbox.exe"
)

// UsesMXC reports whether the gateway confines host processes with MXC.
func (m Manifest) UsesMXC() bool { return m.ComputeDriver == computeDriverMXC }

func (m Manifest) mxcProgramPath() string {
	return filepath.Join(filepath.Dir(m.GatewayBinary), mxcProgram)
}

// recordMXCPrograms pins the programs that the gateway starts from its folder.
func (m *Manifest) recordMXCPrograms() error {
	folder := filepath.Dir(m.GatewayBinary)
	if filepath.Dir(m.SupervisorBinary) != folder {
		return errors.New("OpenShell gateway and supervisor must share one folder")
	}
	m.CompanionHashes = map[string]string{}
	for _, name := range []string{mxcProgram, boundaryProgram} {
		hash, err := HashFile(filepath.Join(folder, name))
		if err != nil {
			return fmt.Errorf("read %s: %w", name, err)
		}
		m.CompanionHashes[name] = hash
	}
	return nil
}

func (m Manifest) validateMXCMetadata() error {
	if m.DockerHost != "" || m.DockerArchitecture != "" || m.SupervisorImage != "" || m.ServiceManager != standaloneManager {
		return errors.New("MXC gateway manifest contains container settings")
	}
	if len(m.CompanionHashes) != 2 || !validHash(m.CompanionHashes[mxcProgram]) || !validHash(m.CompanionHashes[boundaryProgram]) {
		return errors.New("MXC gateway manifest lacks its program hashes")
	}
	return nil
}

func (m Manifest) companionChecks() map[string]string {
	checks := make(map[string]string, len(m.CompanionHashes))
	for name, hash := range m.CompanionHashes {
		checks[filepath.Join(filepath.Dir(m.GatewayBinary), name)] = hash
	}
	return checks
}

func renderMXCDriver(v Manifest) []string {
	q := strconv.Quote
	return []string{
		"[openshell.drivers.mxc]", "allow_driver_config = true",
		"wxc_exec_path = " + q(v.mxcProgramPath()),
		"state_dir = " + q(filepath.Join(v.DataDir, "mxc")),
		"backend = \"process_container\"", "debug = false", "",
	}
}

func standaloneDefinition(v Manifest) []byte {
	return []byte(strings.Join([]string{
		"manager=" + standaloneManager,
		"identity=" + v.ServiceIdentity,
		"gateway_binary=" + v.GatewayBinary,
		"gateway_binary_sha256=" + v.GatewayBinaryHash,
		"config=" + v.ConfigPath,
		"database=" + v.DatabasePath,
		"port=" + strconv.Itoa(v.Port),
		"",
	}, "\n"))
}

// hardenDataDirectory gives the gateway's folder for MXC state a private list
// before the gateway creates it with inherited access.
func hardenDataDirectory(v Manifest) error {
	return hostfs.MkdirAll(filepath.Join(v.DataDir, "mxc"))
}
