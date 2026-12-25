// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package hostfs

import "os"

// Rename is os.Rename.
func Rename(from, to string) error { return os.Rename(from, to) }
