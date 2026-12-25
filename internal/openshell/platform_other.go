// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package openshell

import "context"

// Version is the OpenShell release this host runs.
const Version = imageReleaseVersion

func hostCompatibility() (Compatibility, error) { return loadCompatibility() }

func (r *Runtime) ensureHostTool(context.Context, string) (string, bool, error) {
	return "", false, nil
}
