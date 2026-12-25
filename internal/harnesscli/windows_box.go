// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

package harnesscli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/NVIDIA/NOCA/internal/mxcbox"
	"github.com/NVIDIA/NOCA/internal/openshell"
	"github.com/NVIDIA/NOCA/internal/sandboxpkg"
)

// boxLaunch is a task start that the resident process of a Windows sandbox handles.
type boxLaunch struct {
	box *mxcbox.Box
	id  string
}

type boxLaunchStatus struct {
	Known   bool   `json:"known"`
	PID     int    `json:"pid"`
	Running bool   `json:"running"`
	Output  string `json:"output"`
}

func (c *Client) box(target string) (*mxcbox.Box, error) {
	box, err := mxcbox.For(c.Runtime, target)
	if err == nil && box != nil && c.AgentRuntime != sandboxpkg.RuntimeNative {
		return nil, errors.New("Windows sandboxes run only the native agent")
	}
	return box, err
}

func (c *Client) boxExec(ctx context.Context, target string, timeout int, argv []string) (openshell.Result, error) {
	command := []string{sandboxCommand, "exec", "-n", target, noTTYFlag, timeoutFlag, strconv.Itoa(timeout), "--"}
	return c.Runtime.Run(ctx, append(command, argv...)...)
}

// launchInBox starts the agent and waits until the resident process has done so.
// Windows cannot detach a program from sandbox exec.
func (c *Client) launchInBox(ctx context.Context, box *mxcbox.Box, target, taskID string, argv []string) (int, *boxLaunch, error) {
	prefix := box.AgentCommand()[:3] // python -m noca_agent
	id, err := box.RequestLaunch(taskID, argv[len(prefix):])
	if err != nil {
		return 0, nil, fmt.Errorf("request the task start: %w", err)
	}
	launch := &boxLaunch{box: box, id: id}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for {
		status, err := c.boxLaunchStatus(ctx, target, launch)
		if err == nil && status.Known {
			if status.PID <= 0 {
				err = fmt.Errorf("agent failed to start: %s", strings.TrimSpace(status.Output))
				return 0, nil, errors.Join(err, box.FinishLaunch(id))
			}
			return status.PID, launch, nil
		}
		if err == nil {
			err = waitForPoll(ctx)
		}
		if err != nil {
			err = fmt.Errorf("the sandbox did not start the agent; if its gateway was restarted, run `noca sandbox restore %s`: %w", target, err)
			return 0, nil, errors.Join(err, box.FinishLaunch(id))
		}
	}
}

func waitForPoll(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(200 * time.Millisecond):
		return nil
	}
}

func (c *Client) boxLaunchStatus(ctx context.Context, target string, launch *boxLaunch) (boxLaunchStatus, error) {
	var status boxLaunchStatus
	result, err := c.boxExec(ctx, target, 10, launch.box.LaunchStatusCommand(launch.id))
	if err != nil {
		return status, err
	}
	if err := json.Unmarshal([]byte(result.Stdout), &status); err != nil {
		return status, fmt.Errorf("decode the task start state: %w", err)
	}
	return status, nil
}
