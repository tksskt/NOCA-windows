// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
// Modified by The NOCA Windows port contributors, 2026.

// Package inferenceendpoint defines the fixed host-local inference contract.
package inferenceendpoint

const (
	Port    = "8090"
	Listen  = "127.0.0.1:" + Port
	Origin  = "http://" + Host + ":" + Port
	BaseURL = Origin + "/v1"
)
