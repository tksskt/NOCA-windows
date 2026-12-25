// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

package inferenceendpoint

// Host is the address that sandboxes use for the router. A Windows sandbox shares
// the network of the host, so it reaches the loopback address directly.
const Host = "127.0.0.1"
