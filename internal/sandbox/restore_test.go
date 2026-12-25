// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/NVIDIA/NOCA/internal/mxcbox"
	"github.com/NVIDIA/NOCA/internal/mxcbox/mxcboxtest"
	"github.com/NVIDIA/NOCA/internal/openshell"
)

// restoreGateway holds at most one sandbox, as the gateway does.
type restoreGateway struct {
	box        *mxcbox.Box
	live       string // Object ID, empty when the gateway has no sandbox.
	label      string
	running    bool
	run        string
	policy     string
	policyErr  error
	created    int
	calls      []string
	createPath string
}

func (g *restoreGateway) SandboxBox(string) (*mxcbox.Box, error) { return g.box, nil }
func (g *restoreGateway) GatewayRun() string                     { return g.run }
func (g *restoreGateway) CurrentCompatibility() openshell.Compatibility {
	return openshell.Compatibility{}
}
func (g *restoreGateway) EnsureBinary(context.Context) (string, error) { return "", nil }

func (g *restoreGateway) identity() string {
	return fmt.Sprintf(`{"id":%q,"name":"box","workspace":"default","phase":"Ready","labels":{%q:%q,%q:%q}}`,
		g.live, ManagedByLabel, ManagedByValue, InstallationLabel, g.label)
}

func (g *restoreGateway) CreateSandboxOwnedWithEnv(_ context.Context, _, path string, _, labels map[string]string) (openshell.Result, error) {
	g.created++
	g.live, g.label, g.running, g.createPath, g.policy = fmt.Sprintf("new-%d", g.created), labels[InstallationLabel], true, path, "version: 1\n"
	return openshell.Result{Stdout: g.identity()}, nil
}

func (g *restoreGateway) Run(_ context.Context, args ...string) (openshell.Result, error) {
	at := slices.IndexFunc(args, func(arg string) bool { return arg == "sandbox" || arg == "policy" })
	command := strings.Join(args[at:at+2], " ")
	g.calls = append(g.calls, command)
	switch command {
	case "sandbox get":
		if g.live == "" {
			return openshell.Result{Stderr: "sandbox not found"}, errors.New("exit status 1")
		}
		return openshell.Result{Stdout: g.identity()}, nil
	case "sandbox exec":
		if !g.running {
			return openshell.Result{}, errors.New("exit status 1")
		}
	case "sandbox delete":
		g.live, g.running = "", false
	case "policy get":
		return openshell.Result{Stdout: g.policy}, nil
	case "policy set":
		if g.policyErr != nil {
			return openshell.Result{}, g.policyErr
		}
		data, err := os.ReadFile(args[at+3])
		g.policy = string(data)
		return openshell.Result{}, err
	}
	return openshell.Result{}, nil
}

func restoreFixture(t *testing.T) (*Manager, *restoreGateway) {
	t.Helper()
	gateway := &restoreGateway{box: mxcboxtest.New(t, "box"), live: "old", label: "installation", running: true, run: "1"}
	store := NewStore(filepath.Join(t.TempDir(), "sandboxes.yaml"))
	if err := store.UpsertSandbox(Record{
		ID: "box", Mode: "managed", State: "ready", OpenShellObjectID: "old", Workspace: "default", GatewayRun: "1",
		LinkedVM: "vm", LinkedVMHost: "10.0.0.5", ActiveTaskID: "t1", InstallationID: "installation",
		OwnershipLabels: OwnershipLabelSnapshot{ManagedBy: ManagedByValue, InstallationID: "installation"},
	}); err != nil {
		t.Fatal(err)
	}
	return NewManager(store, gateway, mxcbox.Packages{}, nil), gateway
}

func TestRestoreLeavesARunningSandboxAlone(t *testing.T) {
	manager, gateway := restoreFixture(t)
	restored, err := manager.Restore(context.Background(), "box")
	if err != nil || restored || gateway.created != 0 || slices.Contains(gateway.calls, "sandbox delete") {
		t.Fatalf("restored=%v err=%v calls=%v", restored, err, gateway.calls)
	}
}

func TestRestoreStartsAStoppedSandbox(t *testing.T) {
	for name, stop := range map[string]func(*restoreGateway){
		"gone":           func(g *restoreGateway) { g.live, g.running, g.run = "", false, "2" },
		"still listed":   func(g *restoreGateway) { g.running, g.run = false, "2" },
		"program ended":  func(g *restoreGateway) { g.running = false },
		"foreign object": func(g *restoreGateway) { g.live = "interrupted restore" },
	} {
		t.Run(name, func(t *testing.T) {
			manager, gateway := restoreFixture(t)
			stop(gateway)
			if _, err := gateway.box.RequestLaunch("t1", []string{"run"}); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(gateway.box.ConfigPath())
			if err != nil {
				t.Fatal(err)
			}
			restored, err := manager.Restore(context.Background(), "box")
			if err != nil || !restored || gateway.created != 1 || gateway.createPath != gateway.box.PackageDir() {
				t.Fatalf("restored=%v created=%d err=%v", restored, gateway.created, err)
			}
			record, err := manager.Store.GetSandbox("box")
			if err != nil || record.OpenShellObjectID != "new-1" || record.State != "ready" || record.GatewayRun != gateway.run ||
				record.LinkedVM != "vm" || record.ActiveTaskID != "t1" {
				t.Fatalf("record=%+v err=%v", record, err)
			}
			if !strings.Contains(gateway.policy, "10.0.0.5") {
				t.Fatalf("the target is not allowed:\n%s", gateway.policy)
			}
			after, err := os.ReadFile(gateway.box.ConfigPath())
			if err != nil || string(after) != string(before) {
				t.Fatalf("the configuration changed: %v", err)
			}
			if left, err := os.ReadDir(filepath.Join(filepath.Dir(gateway.box.ConfigPath()), "launch")); err != nil || len(left) != 0 {
				t.Fatalf("old start requests remain: %v %v", left, err)
			}
			if name == "still listed" && slices.Contains(gateway.calls, "sandbox exec") {
				t.Fatal("waited for a sandbox of an earlier gateway run")
			}
		})
	}
}

func TestRestoreCanBeRepeatedAfterAFailure(t *testing.T) {
	manager, gateway := restoreFixture(t)
	gateway.live, gateway.running, gateway.run = "", false, "2"
	gateway.policyErr = errors.New("policy refused")
	if _, err := manager.Restore(context.Background(), "box"); err == nil || !strings.Contains(err.Error(), "repeat the restore") {
		t.Fatalf("err=%v", err)
	}
	gateway.policyErr = nil
	if restored, err := manager.Restore(context.Background(), "box"); err != nil || !restored || gateway.live != "new-2" {
		t.Fatalf("restored=%v live=%s err=%v", restored, gateway.live, err)
	}
}

func TestRestoreRefusesOtherSandboxes(t *testing.T) {
	manager, gateway := restoreFixture(t)
	gateway.label = "another installation"
	if _, err := manager.Restore(context.Background(), "box"); err == nil || gateway.live != "old" {
		t.Fatalf("replaced a sandbox of another installation: %v", err)
	}
	gateway.box = nil
	if _, err := manager.Restore(context.Background(), "box"); err == nil || !strings.Contains(err.Error(), "only Windows") {
		t.Fatalf("container sandbox: %v", err)
	}
	if _, err := manager.Restore(context.Background(), "unknown"); err == nil {
		t.Fatal("restored an unknown sandbox")
	}
}
