// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

package harnesscli

import (
	"context"
	"encoding/json"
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
	"github.com/NVIDIA/NOCA/internal/sandboxpkg"
)

// boxAgent stands in for the resident process and the agent of one sandbox.
type boxAgent struct {
	t        *testing.T
	box      *mxcbox.Box
	status   string
	requests []map[string]any
}

func (a *boxAgent) SandboxBox(string) (*mxcbox.Box, error) { return a.box, nil }

func (a *boxAgent) Run(_ context.Context, args ...string) (openshell.Result, error) {
	command := args[slices.Index(args, "--")+1:]
	if command[0] != a.box.Python() {
		a.t.Fatalf("a Windows sandbox has no %s", command[0])
	}
	if command[2] == "noca_agent.windows_host" {
		id := command[slices.Index(command, "--status")+1]
		data, err := os.ReadFile(filepath.Join(filepath.Dir(a.box.ConfigPath()), "launch", id+".json"))
		if err != nil {
			a.t.Fatal(err)
		}
		var request map[string]any
		if err := json.Unmarshal(data, &request); err != nil {
			a.t.Fatal(err)
		}
		a.requests = append(a.requests, request)
		return openshell.Result{Stdout: a.status}, nil
	}
	switch command[len(a.box.AgentCommand())] {
	case "list":
		return nativeResponse(`{"tasks":[]}`), nil
	case "status":
		return openshell.Result{Stdout: `{"ok":false,"error":{"code":"task_not_found"}}`}, errors.New("exit 4")
	case "events":
		if len(a.requests) < 2 {
			return nativeResponse(`{"events":[]}`), nil
		}
		return nativeResponse(`{"events":[{"seq":1,"kind":"runner_acquired","data":{"pid":42}}]}`), nil
	}
	a.t.Fatalf("unexpected %v", command)
	return openshell.Result{}, nil
}

func startInBox(t *testing.T, status string) (*boxAgent, error) {
	t.Helper()
	agent := &boxAgent{t: t, box: mxcboxtest.New(t, "box"), status: status}
	client := &Client{AgentRuntime: sandboxpkg.RuntimeNative, Runtime: agent}
	err := client.Start(t.Context(), "box", "t1", "日本語 & \"quotes\"", "")
	left, readErr := os.ReadDir(filepath.Join(filepath.Dir(agent.box.ConfigPath()), "launch"))
	if readErr != nil || len(left) != 0 {
		t.Fatalf("the start request remains: %v %v", left, readErr)
	}
	return agent, err
}

func TestTaskStartsThroughTheResidentProcess(t *testing.T) {
	agent, err := startInBox(t, `{"known":true,"pid":42,"running":true}`)
	if err != nil {
		t.Fatal(err)
	}
	arguments := fmt.Sprint(agent.requests[0]["arguments"])
	if agent.requests[0]["task_id"] != "t1" || !strings.Contains(arguments, "run --task-id t1 --query 日本語 & \"quotes\" --mode sequential") || strings.Contains(arguments, "noca_agent ") {
		t.Fatalf("request=%v", agent.requests[0])
	}
}

func TestTaskStartReportsWhyTheAgentEnded(t *testing.T) {
	for _, status := range []string{
		`{"known":true,"pid":0,"running":false,"output":"invalid_configuration"}`,
		`{"known":true,"pid":43,"running":false,"output":"invalid_configuration"}`,
	} {
		if _, err := startInBox(t, status); err == nil || !strings.Contains(err.Error(), "invalid_configuration") {
			t.Fatalf("%s: %v", status, err)
		}
	}
}

func TestBoxRefusesOtherStateFoldersAndRuntimes(t *testing.T) {
	agent := &boxAgent{t: t, box: mxcboxtest.New(t, "box")}
	client := &Client{AgentRuntime: sandboxpkg.RuntimeNative, Runtime: agent}
	if _, err := client.Status(t.Context(), "box", "t1", "/other"); err == nil {
		t.Fatal("accepted another state folder")
	}
	client.AgentRuntime = sandboxpkg.RuntimeCodex
	if _, err := client.box("box"); err == nil {
		t.Fatal("accepted the Codex runtime")
	}
}
