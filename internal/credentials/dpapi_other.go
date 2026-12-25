// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package credentials

func protectData(_, _ []byte) ([]byte, error) { return nil, ErrUnsupported }

func unprotectData(_, _ []byte) ([]byte, error) { return nil, ErrUnsupported }
