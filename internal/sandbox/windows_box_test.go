// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NVIDIA/NOCA/internal/mxcbox"
	"github.com/NVIDIA/NOCA/internal/mxcbox/mxcboxtest"
	"github.com/NVIDIA/NOCA/internal/openshell"
)

// boxPolicyRuntime keeps one policy, as the gateway does.
type boxPolicyRuntime struct {
	box    *mxcbox.Box
	policy string
	sets   int
}

func (r *boxPolicyRuntime) SandboxBox(string) (*mxcbox.Box, error) { return r.box, nil }

func (r *boxPolicyRuntime) Run(_ context.Context, args ...string) (openshell.Result, error) {
	if args[1] == "set" {
		data, err := os.ReadFile(args[3])
		r.policy, r.sets = string(data), r.sets+1
		return openshell.Result{}, err
	}
	return openshell.Result{Stdout: r.policy}, nil
}

func TestBoxPolicyAllowsOnlyTheBundledPython(t *testing.T) {
	// OpenShell leaves out a network policy without entries.
	runtime := &boxPolicyRuntime{box: mxcboxtest.New(t, "box"), policy: "version: 1\nui:\n  clipboard: none\n"}
	ctx := context.Background()
	if err := updateVMPolicy(ctx, runtime, "box", "10.0.0.5", true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(runtime.policy, "10.0.0.5") || !strings.Contains(runtime.policy, runtime.box.Python()) ||
		strings.Contains(runtime.policy, "/usr/") || !strings.Contains(runtime.policy, "clipboard: none") {
		t.Fatalf("policy:\n%s", runtime.policy)
	}
	if err := updateVMPolicy(ctx, runtime, "box", "10.0.0.5", false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(runtime.policy, "10.0.0.5") || runtime.sets != 2 {
		t.Fatalf("sets=%d policy:\n%s", runtime.sets, runtime.policy)
	}
	if err := ReconcileRouterPolicy(ctx, runtime, "box"); err != nil || runtime.sets != 2 {
		t.Fatalf("router policy: sets=%d err=%v", runtime.sets, err)
	}
}

func TestFailedCreationRemovesTheBox(t *testing.T) {
	t.Setenv("NOCA_CREDENTIAL_ROOT", t.TempDir())
	runtime := &fakeRuntime{
		compat: openshell.Compatibility{SandboxPackage: openshell.WindowsSandboxPackage},
		runFunc: func(args ...string) (openshell.Result, error) {
			if strings.Contains(strings.Join(args, " "), "sandbox get") {
				return openshell.Result{Stderr: "sandbox not found"}, os.ErrNotExist
			}
			return openshell.Result{}, os.ErrInvalid
		},
		forceRunFunc: true,
	}
	store := NewStore(filepath.Join(t.TempDir(), "sandboxes.yaml"))
	manager := NewManager(store, runtime, mxcbox.Packages{}, nil)
	archive := mxcboxtest.Bundle(t, mxcboxtest.BundleFiles(), mxcboxtest.BundleFiles())
	options := CreateOptions{Name: "box", AgentImage: archive}
	if _, err := manager.CreateManaged(context.Background(), options); err == nil || !strings.Contains(err.Error(), "--skip-image-verification") {
		t.Fatalf("unsigned bundle: %v", err)
	}
	options.SkipImageVerification = true
	if _, err := manager.CreateManaged(context.Background(), options); err == nil {
		t.Fatal("creation succeeded")
	}
	records, err := store.ListSandboxes()
	if err != nil || len(records) != 0 {
		t.Fatalf("records=%v err=%v", records, err)
	}
	if _, err := mxcbox.Open("box"); err == nil {
		t.Fatal("the folders remain")
	}
}
