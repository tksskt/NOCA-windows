// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/NVIDIA/NOCA/internal/buildinfo"
	"github.com/NVIDIA/NOCA/internal/mxcbox"
	"github.com/NVIDIA/NOCA/internal/mxcbox/mxcboxtest"
)

type fakeRestorer map[string]error

func (f fakeRestorer) Restore(_ context.Context, id string) (bool, error) {
	err, stopped := f[id]
	return stopped && err == nil, err
}

func TestSandboxRestoreCommand(t *testing.T) {
	previous := newSandboxRestorer
	t.Cleanup(func() { newSandboxRestorer = previous })
	newSandboxRestorer = func() (sandboxRestorer, error) {
		return fakeRestorer{"stopped": nil, "broken": errors.New("refused")}, nil
	}
	for id, want := range map[string]string{"stopped": "restored sandbox stopped\n", "running": "sandbox running is already running\n"} {
		var out bytes.Buffer
		sandboxRestoreCmd.SetOut(&out)
		if err := sandboxRestoreCmd.RunE(sandboxRestoreCmd, []string{id}); err != nil || out.String() != want {
			t.Fatalf("%s: %q %v", id, out.String(), err)
		}
	}
	if err := sandboxRestoreCmd.RunE(sandboxRestoreCmd, []string{"broken"}); err == nil {
		t.Fatal("hid a failed restore")
	}
}

func TestReleaseAcceptsOnlyItsOwnBundle(t *testing.T) {
	t.Cleanup(func() { buildinfo.AgentBundleSHA256 = "" })
	bundle := mxcboxtest.Bundle(t, mxcboxtest.BundleFiles(), mxcboxtest.BundleFiles())
	_, err := mxcbox.Packages{}.VerifyBaseImage(context.Background(), bundle, nil)
	if err == nil || !strings.Contains(err.Error(), "--skip-image-verification") {
		t.Fatalf("a build without a pinned bundle: %v", err)
	}
	_, hash, _ := strings.Cut(err.Error(), "SHA-256 ")
	buildinfo.AgentBundleSHA256 = hash[:64]
	if image, err := (mxcbox.Packages{}).VerifyBaseImage(context.Background(), bundle, nil); err != nil || image != bundle {
		t.Fatalf("own bundle: %q %v", image, err)
	}
	buildinfo.AgentBundleSHA256 = strings.Repeat("0", 64)
	if _, err := (mxcbox.Packages{}).VerifyBaseImage(context.Background(), bundle, nil); err == nil || strings.Contains(err.Error(), "--skip-image-verification") {
		t.Fatalf("foreign bundle: %v", err)
	}
}
