// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/NVIDIA/NOCA/internal/config"
	"github.com/NVIDIA/NOCA/internal/sandbox"
)

type sandboxRestorer interface {
	Restore(context.Context, string) (bool, error)
}

var newSandboxRestorer = func() (sandboxRestorer, error) { return buildSandboxManager(io.Discard) }

var sandboxRestoreCmd = &cobra.Command{
	Use:   "restore <target>",
	Short: "Start a Windows sandbox again after its gateway stopped",
	Long: "Start a Windows sandbox again after its gateway stopped. Configuration, target link and task records are kept.\n" +
		"An interrupted task continues only when you ask for it: noca task start <target> --task-id <id>",
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		restorer, err := newSandboxRestorer()
		if err != nil {
			return err
		}
		restored, err := restorer.Restore(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		if wantJSON() {
			return writeJSON(cmd.OutOrStdout(), map[string]any{"sandbox": args[0], "restored": restored})
		}
		message := "sandbox %s is already running\n"
		if restored {
			message = "restored sandbox %s\n"
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), message, args[0])
		return err
	},
}

// restoreSandboxesAfterStart starts the sandboxes that ended with a Windows
// gateway. The gateway itself is ready, so a sandbox that fails is reported and
// does not stop the others.
func restoreSandboxesAfterStart(ctx context.Context, stderr io.Writer) error {
	manifest, _, err := loadGatewayLifecycleState()
	if err != nil || !manifest.UsesMXC() {
		return err
	}
	records, err := sandbox.NewStore(config.SandboxesPath()).ListSandboxes()
	if err != nil || len(records) == 0 {
		return err
	}
	restorer, err := newSandboxRestorer()
	if err != nil {
		return err
	}
	var failures error
	for _, record := range records {
		if record.GatewayName != manifest.Name {
			continue
		}
		restored, err := restorer.Restore(ctx, record.ID)
		switch {
		case err != nil:
			failures = errors.Join(failures, fmt.Errorf("restore sandbox %s: %w", record.ID, err))
		case restored:
			if _, err := fmt.Fprintf(stderr, "restored sandbox %s\n", record.ID); err != nil {
				return err
			}
			if record.ActiveTaskID != "" {
				if _, err := fmt.Fprintf(stderr, "  if its last task was unfinished: noca task start %s --task-id %s\n", record.ID, record.ActiveTaskID); err != nil {
					return err
				}
			}
		}
	}
	return failures
}
