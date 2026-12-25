// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

// Package mxcboxtest makes the host folders of a Windows sandbox for tests.
package mxcboxtest

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/NVIDIA/NOCA/internal/mxcbox"
	"github.com/NVIDIA/NOCA/internal/sandboxpkg"
)

// BundleFiles is the content of a bundle that passes every check.
func BundleFiles() map[string]string {
	return map[string]string{
		"python.exe": "not a real program",
		"Lib/site-packages/noca_agent/__init__.py":           "",
		"Lib/site-packages/noca_agent/skills/plain/SKILL.md": "packaged skill",
	}
}

// Bundle writes an agent bundle. listed holds the files that its index names.
func Bundle(t testing.TB, files, listed map[string]string) string {
	t.Helper()
	hashes := map[string]string{}
	for name, content := range listed {
		sum := sha256.Sum256([]byte(content))
		hashes[name] = hex.EncodeToString(sum[:])
	}
	index, err := json.Marshal(map[string]any{"schema": 1, "platform": "windows-amd64", "python": "3.12.0", "files": hashes})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "noca-agent-windows-amd64.zip")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	archive := zip.NewWriter(file)
	contents := map[string]string{"bundle.json": string(index)}
	for name, content := range files {
		contents[name] = content
	}
	for name, content := range contents {
		entry, err := archive.Create(name)
		if err == nil {
			_, err = entry.Write([]byte(content))
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// New makes the folders of a sandbox in a temporary NOCA home.
func New(t testing.TB, id string) *mxcbox.Box {
	t.Helper()
	if setter, ok := t.(interface{ Setenv(string, string) }); ok {
		setter.Setenv("NOCA_CREDENTIAL_ROOT", filepath.Join(t.TempDir(), ".noca"))
	}
	pkg, err := mxcbox.Packages{}.EnsureExtracted(sandboxpkg.PackageConfig{
		BaseImage: Bundle(t, BundleFiles(), BundleFiles()), SandboxName: id, AgentRuntime: sandboxpkg.RuntimeNative,
	})
	if err != nil {
		t.Fatal(err)
	}
	box, _, err := mxcbox.Create(id, pkg.Path)
	if err != nil {
		t.Fatal(err)
	}
	return box
}
