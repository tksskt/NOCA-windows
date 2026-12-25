// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

package credentials

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/NVIDIA/NOCA/internal/hostfs"
)

func TestDPAPIStoreRoundTrip(t *testing.T) {
	ctx := context.Background()
	store := &Store{Root: filepath.Join(t.TempDir(), "noca")}
	secret := []byte("synthetic-dpapi-marker")
	ref, err := store.Create(ctx, "provider", "openai", secret)
	if err != nil {
		t.Fatal(err)
	}
	if cfg, err := store.Configuration(); err != nil || cfg.Backend != "dpapi" {
		t.Fatalf("backend = %+v, %v", cfg, err)
	}
	reopened := &Store{Root: store.Root}
	if got, err := reopened.Read(ctx, ref); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("read back failed: %v", err)
	}
	checkCredentialMarkerAbsent(t, store.Root)

	path, _ := (&dpapiBackend{Root: filepath.Join(store.Root, "encrypted-credentials")}).locate(ref)
	for _, name := range []string{path, filepath.Dir(path), store.Root} {
		info, err := os.Lstat(name)
		if err != nil || !hostfs.Private(name, info) {
			t.Fatalf("%s is not private: %v", name, err)
		}
	}
	if err := store.Delete(ctx, ref); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Read(ctx, ref); !errors.Is(err, ErrMissing) {
		t.Fatalf("deleted value: %v", err)
	}
}

func TestDPAPIRejectsMovedAndDamagedValues(t *testing.T) {
	ctx := context.Background()
	backend := &dpapiBackend{Root: filepath.Join(t.TempDir(), "values")}
	if err := backend.Create(ctx, "first", []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := backend.Create(ctx, "first", []byte("two")); !errors.Is(err, ErrConflict) {
		t.Fatalf("overwrite: %v", err)
	}
	first, _ := backend.locate("first")
	second, _ := backend.locate("second")
	raw, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	if err := WritePrivate(second, raw); err != nil {
		t.Fatal(err)
	}
	if value, err := backend.Read(ctx, "second"); err == nil {
		t.Fatalf("value moved to another reference was accepted: %q", value)
	}
	raw[len(raw)/2] ^= 0xff
	if err := WritePrivate(first, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := backend.Read(ctx, "first"); err == nil {
		t.Fatal("damaged value was accepted")
	}
}
