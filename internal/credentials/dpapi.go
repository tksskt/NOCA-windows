// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

package credentials

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
)

// dpapiBackend keeps values encrypted with the Windows Data Protection API in
// files that only the current user can open. Windows holds the encryption key.
type dpapiBackend struct{ Root string }

func (d *dpapiBackend) locate(ref string) (string, []byte) {
	hash := sha256.Sum256([]byte(ref))
	return filepath.Join(d.Root, "ncu-"+hex.EncodeToString(hash[:])+".dpapi"), []byte("noca-credential\x00" + ref)
}

// Probe checks a round trip in memory, so a refused store leaves no file behind.
func (d *dpapiBackend) Probe(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	want := []byte("probe")
	encrypted, err := protectData(want, want)
	if err != nil {
		return err
	}
	got, err := unprotectData(encrypted, want)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return ErrCorrupt
	}
	return nil
}

func (d *dpapiBackend) Create(ctx context.Context, ref string, value []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	path, entropy := d.locate(ref)
	if _, err := os.Lstat(path); err == nil {
		return ErrConflict
	} else if !os.IsNotExist(err) {
		return ErrDenied
	}
	encrypted, err := protectData(value, entropy)
	if err != nil {
		return err
	}
	return WritePrivate(path, encrypted)
}

func (d *dpapiBackend) Read(ctx context.Context, ref string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	path, entropy := d.locate(ref)
	encrypted, err := readPrivateLimit(path, false, 2*MaxBytes)
	if os.IsNotExist(err) {
		return nil, ErrMissing
	}
	if err != nil {
		return nil, err
	}
	return unprotectData(encrypted, entropy)
}

func (d *dpapiBackend) Delete(_ context.Context, ref string) error {
	path, _ := d.locate(ref)
	if _, err := readPrivateLimit(path, false, 2*MaxBytes); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return ErrDenied
	}
	return nil
}
