// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package managedgateway

import (
	"os"

	"github.com/NVIDIA/NOCA/internal/credentials"
)

var credentialStorageEnabled = credentials.Enabled

// probeWildcardPort makes AllocatePort also try all addresses, because the
// container gateway listens on them.
const probeWildcardPort = true

func processRun(int) string { return "" }

func windowsInspector() StateInspector { return nil }

func gatewayProcessEnvironment() []string { return os.Environ() }
