// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

package credentials

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

// protectData encrypts with the Windows key of the signed-in user. The context
// is mixed in, so a blob copied to another reference does not decrypt.
func protectData(value, context []byte) ([]byte, error) {
	var out windows.DataBlob
	if err := windows.CryptProtectData(dataBlob(value), nil, dataBlob(context), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, ErrUnavailable
	}
	return takeBlob(out), nil
}

func unprotectData(encrypted, context []byte) ([]byte, error) {
	var out windows.DataBlob
	err := windows.CryptUnprotectData(dataBlob(encrypted), nil, dataBlob(context), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	if errors.Is(err, windows.ERROR_INVALID_DATA) || errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return nil, ErrCorrupt
	}
	if err != nil { // For example, the blob belongs to another Windows user.
		return nil, ErrUnavailable
	}
	return takeBlob(out), nil
}

func dataBlob(data []byte) *windows.DataBlob {
	if len(data) == 0 {
		return &windows.DataBlob{}
	}
	return &windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
}

// takeBlob copies the result and wipes the buffer that Windows allocated.
func takeBlob(blob windows.DataBlob) []byte {
	if blob.Data == nil {
		return nil
	}
	defer func() { _, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(blob.Data))) }()
	raw := unsafe.Slice(blob.Data, blob.Size)
	result := append([]byte(nil), raw...)
	clear(raw)
	return result
}
