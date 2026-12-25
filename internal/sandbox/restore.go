// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/NVIDIA/NOCA/internal/mxcbox"
	"github.com/NVIDIA/NOCA/internal/openshell"
)

// Restore starts a Windows sandbox again after its gateway stopped. The gateway
// cannot do so itself: the sandbox was a program of the gateway and ended with it.
// Configuration, target link and task records stay on the host and are used again.
// It reports false when the sandbox still runs.
func (m *Manager) Restore(ctx context.Context, id string) (bool, error) {
	restored := false
	err := withSandboxPolicyLock(ctx, id, func() error {
		var err error
		restored, err = m.restoreUnlocked(ctx, id)
		return err
	})
	return restored, err
}

func (m *Manager) restoreUnlocked(ctx context.Context, id string) (bool, error) {
	record, err := m.Store.GetSandbox(id)
	if err != nil {
		return false, err
	}
	if record.State == "creating" {
		return false, fmt.Errorf("sandbox %s was never completely created; run `noca sandbox destroy %s` and create it again", id, id)
	}
	runtime, err := m.runtimeForRecord(record)
	if err != nil {
		return false, err
	}
	box, err := mxcbox.For(runtime, id)
	if err != nil {
		return false, err
	}
	if box == nil {
		return false, errors.New("only Windows sandboxes need to be restored; container sandboxes restart with their gateway")
	}
	record.Workspace = normalizedSandboxWorkspace(record.Workspace)
	if running, err := m.removeStopped(ctx, runtime, record, box); err != nil || running {
		return false, err
	}
	if err := box.ClearLaunches(); err != nil {
		return false, err
	}
	labels := map[string]string{ManagedByLabel: record.OwnershipLabels.ManagedBy, InstallationLabel: record.OwnershipLabels.InstallationID}
	result, err := m.createOwnedSandbox(ctx, id, box.PackageDir(), nil, labels)
	if err != nil {
		return false, &OpenShellError{Err: err, Output: combineOpenShellOutput(result)}
	}
	identity, ok := parseCreatedSandbox(result.Stdout)
	if !ok || validateOwnedSandboxIdentity(identity, record) != nil || !strings.EqualFold(identity.Phase, "ready") {
		return false, errors.New("OpenShell sandbox create returned an invalid Ready identity; repeat the restore")
	}
	// The gateway starts the sandbox with its first policy, which allows no target.
	if record.LinkedVM != "" && record.LinkedVMHost != "" {
		if err := updateVMPolicy(ctx, runtime, id, record.LinkedVMHost, true); err != nil {
			return false, fmt.Errorf("sandbox %s runs, but cannot reach its target yet; repeat the restore: %w", id, err)
		}
	}
	_, err = m.Store.updateSandbox(id, func(current *Record) error {
		current.OpenShellObjectID = identity.ID
		current.Workspace = identity.Workspace
		current.State = "ready"
		current.GatewayRun = m.gatewayRun()
		current.UpdatedAt = m.Now()
		current.LastRefreshAt = current.UpdatedAt
		return nil
	})
	return err == nil, err
}

func (m *Manager) gatewayRun() string {
	if runtime, ok := m.Runtime.(interface{ GatewayRun() string }); ok {
		return runtime.GatewayRun()
	}
	return ""
}

// removeStopped reports whether the recorded sandbox still runs, and otherwise
// removes what the gateway kept of it. The gateway can list a sandbox as ready for
// a while after its program ended. A sandbox of an earlier gateway process has
// ended for certain; otherwise only a program that runs in it is proof.
// An object that is not the recorded one comes from an interrupted restore.
func (m *Manager) removeStopped(ctx context.Context, runtime Runtime, record Record, box *mxcbox.Box) (bool, error) {
	result, err := runtime.Run(ctx, sandboxGetArgs(record, record.Workspace)...)
	if err != nil {
		if isMissingSandbox(err, result) {
			return false, nil
		}
		return false, &OpenShellError{Err: err, Output: combineOpenShellOutput(result)}
	}
	identity, ok := parseCreatedSandbox(result.Stdout)
	if !ok {
		return false, errors.New("OpenShell sandbox get returned an invalid structured identity")
	}
	if err := validateOwnedSandboxIdentity(identity, record); err != nil {
		return false, fmt.Errorf("refusing to replace sandbox %s: %w", record.ID, err)
	}
	run := m.gatewayRun()
	sameRun := run == "" || record.GatewayRun == "" || run == record.GatewayRun
	if sameRun && identity.ID == record.OpenShellObjectID {
		arguments := append([]string{"sandbox", "exec", "-n", record.ID, "--no-tty", "--timeout", "20", "--"}, box.PingCommand()...)
		// Deleting ends running tasks, so one failure on a busy computer is not enough.
		for range 2 {
			if _, err := runtime.Run(ctx, arguments...); err == nil {
				return true, nil
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	result, err = runtime.Run(ctx, "sandbox", "delete", record.ID)
	if err != nil && !isMissingSandbox(err, result) {
		return false, &OpenShellError{Err: err, Output: combineOpenShellOutput(result)}
	}
	return false, openshell.WaitSandboxDeletion(ctx, runtime, result, record.ID)
}
