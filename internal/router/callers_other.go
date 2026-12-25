// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package router

// CallersNeedKeys tells whether model requests need the key of a sandbox.
const CallersNeedKeys = false
