// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

package mxcbox_test

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/NVIDIA/NOCA/internal/config"
	"github.com/NVIDIA/NOCA/internal/inferenceendpoint"
	"github.com/NVIDIA/NOCA/internal/mxcbox"
	"github.com/NVIDIA/NOCA/internal/mxcbox/mxcboxtest"
	"github.com/NVIDIA/NOCA/internal/openshell"
	"github.com/NVIDIA/NOCA/internal/sandboxpkg"
)

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func imported(t *testing.T, archive string) (sandboxpkg.ExtractedPackage, error) {
	t.Helper()
	return mxcbox.Packages{}.EnsureExtracted(sandboxpkg.PackageConfig{BaseImage: archive, SandboxName: "box", AgentRuntime: sandboxpkg.RuntimeNative})
}

func TestBundleImportRepairsAChangedFile(t *testing.T) {
	t.Setenv("NOCA_CREDENTIAL_ROOT", t.TempDir())
	archive := mxcboxtest.Bundle(t, mxcboxtest.BundleFiles(), mxcboxtest.BundleFiles())
	first, err := imported(t, archive)
	if err != nil || first.Name != openshell.WindowsSandboxPackage {
		t.Fatalf("package=%+v err=%v", first, err)
	}
	python := filepath.Join(first.Path, "python.exe")
	if err := os.WriteFile(python, []byte("replaced"), 0o600); err != nil {
		t.Fatal(err)
	}
	second, err := imported(t, archive)
	if err != nil || second != first || read(t, python) != "not a real program" {
		t.Fatalf("package=%+v err=%v", second, err)
	}
}

func TestBundleImportRejectsUnsafeArchives(t *testing.T) {
	good := mxcboxtest.BundleFiles()
	with := func(name, content string) map[string]string {
		files := maps.Clone(good)
		files[name] = content
		return files
	}
	for name, archive := range map[string]struct{ files, listed map[string]string }{
		"parent folder":     {with("../outside.txt", "x"), with("../outside.txt", "x")},
		"backslash":         {with(`..\outside.txt`, "x"), with(`..\outside.txt`, "x")},
		"absolute":          {with("C:/outside.txt", "x"), with("C:/outside.txt", "x")},
		"same Windows name": {with("PYTHON.exe", "x"), with("PYTHON.exe", "x")},
		"unlisted file":     {with("extra.py", "x"), good},
		"missing file":      {good, with("extra.py", "x")},
		"changed file":      {with("python.exe", "x"), good},
		"no Python":         {map[string]string{"a": "x"}, map[string]string{"a": "x"}},
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("NOCA_CREDENTIAL_ROOT", home)
			if pkg, err := imported(t, mxcboxtest.Bundle(t, archive.files, archive.listed)); err == nil {
				t.Fatalf("accepted as %s", pkg.Path)
			}
			entries, err := os.ReadDir(filepath.Join(home, "cache", "agent-bundles"))
			if err != nil || len(entries) != 0 {
				t.Fatalf("left behind %v err=%v", entries, err)
			}
		})
	}
	t.Setenv("NOCA_CREDENTIAL_ROOT", t.TempDir())
	if _, err := imported(t, ""); err == nil || !strings.Contains(err.Error(), "--agent-image") {
		t.Fatalf("missing bundle: %v", err)
	}
}

func TestBoxSettings(t *testing.T) {
	box := mxcboxtest.New(t, "box")
	folder := filepath.Dir(filepath.Dir(box.ConfigPath()))
	settings := read(t, box.ConfigPath())
	for _, stale := range []string{"/app/", "/sandbox/", `"dummy"`, "openshell.internal:8090/v1\"\napi_key = \"dummy"} {
		if strings.Contains(settings, stale) {
			t.Errorf("configuration still has %q", stale)
		}
	}
	if !strings.Contains(settings, inferenceendpoint.BaseURL) {
		t.Error("configuration does not name the router")
	}
	var policy struct {
		Files struct {
			ReadOnly  []string `yaml:"read_only"`
			ReadWrite []string `yaml:"read_write"`
			Workdir   bool     `yaml:"include_workdir"`
		} `yaml:"filesystem_policy"`
		Network map[string]any `yaml:"network_policies"`
		UI      map[string]any `yaml:"ui"`
	}
	if err := yaml.Unmarshal([]byte(read(t, filepath.Join(folder, "package", "policy.yaml"))), &policy); err != nil {
		t.Fatal(err)
	}
	if len(policy.Files.ReadWrite) != 1 || policy.Files.ReadWrite[0] != filepath.Join(folder, "work") || policy.Files.Workdir ||
		len(policy.Files.ReadOnly) != 2 || len(policy.Network) != 0 || policy.UI["clipboard"] != "none" || policy.UI["allow_input_injection"] != false {
		t.Errorf("unexpected policy %+v", policy)
	}
	var driver struct {
		MXC struct {
			Command []string `json:"command"`
		} `json:"mxc"`
	}
	if err := json.Unmarshal([]byte(read(t, filepath.Join(folder, "package", openshell.DriverConfigFile))), &driver); err != nil || driver.MXC.Command[0] != box.Python() {
		t.Errorf("driver=%+v err=%v", driver, err)
	}
	if read(t, filepath.Join(folder, "control", "skills", "plain", "SKILL.md")) != "packaged skill" {
		t.Error("packaged skills are missing")
	}
}

func TestEarlierFoldersAreKept(t *testing.T) {
	box := mxcboxtest.New(t, "box")
	archive := mxcboxtest.Bundle(t, mxcboxtest.BundleFiles(), mxcboxtest.BundleFiles())
	if _, err := imported(t, archive); err == nil {
		t.Fatal("a sandbox would replace the folders of an earlier one")
	}
	if _, err := os.Stat(box.ConfigPath()); err != nil {
		t.Fatal(err)
	}
}

func TestRemoveDeletesFoldersAndRouterKey(t *testing.T) {
	box := mxcboxtest.New(t, "box")
	callers := filepath.Join(config.Dir(), "router-callers.json")
	if !strings.Contains(read(t, callers), "sandbox:box") {
		t.Fatal("the sandbox has no router key")
	}
	for range 2 {
		if err := mxcbox.Remove("box"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(box.ConfigPath()); !os.IsNotExist(err) || strings.Contains(read(t, callers), "sandbox:box") {
		t.Fatalf("something remains: %v", err)
	}
	if err := mxcbox.Remove("../outside"); err != nil {
		t.Fatal(err)
	}
}

func TestLaunchRequestIsRemoved(t *testing.T) {
	box := mxcboxtest.New(t, "box")
	id, err := box.RequestLaunch("t1", []string{"run", "--query", "日本語 \"quoted\""})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(filepath.Dir(box.ConfigPath()), "launch", id+".json")
	if !strings.Contains(read(t, path), "日本語") {
		t.Fatal("the request lost its text")
	}
	if err := box.FinishLaunch("../../config"); err == nil {
		t.Fatal("accepted a path")
	}
	if err := box.FinishLaunch(id); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("the request with the task text remains")
	}
}

func TestUpdateConfigKeepsTheFileAfterAnError(t *testing.T) {
	box := mxcboxtest.New(t, "box")
	before := read(t, box.ConfigPath())
	err := box.UpdateConfig(context.Background(), func([]byte) ([]byte, error) { return []byte("x"), os.ErrInvalid })
	if err == nil || read(t, box.ConfigPath()) != before {
		t.Fatalf("err=%v", err)
	}
}
