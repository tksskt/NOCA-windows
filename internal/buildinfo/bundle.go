// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

package buildinfo

// AgentBundleSHA256 names the one Windows agent bundle that belongs to this
// build. The release build sets it; it is empty in other builds. Whoever trusts
// the program can therefore trust the bundle without a second signature.
var AgentBundleSHA256 string
