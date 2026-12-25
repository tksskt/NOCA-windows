// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

package sandboxcfg

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/NVIDIA/NOCA/internal/mxcbox"
)

// The host owns the configuration of a Windows sandbox, so these functions edit
// the file directly instead of running a script in the sandbox.

var (
	managedServiceField = regexp.MustCompile(`^\s*(base_host|auth_header|auth_token|auth_token_ref|auth_token_file|ca_file|(computer_use|browser|terminal_use)_(url|port))\s*=`)
	parserEnabledField  = regexp.MustCompile(`^\s*enabled\s*=`)
)

// ConfigureBoxServices points the agent at a target. An empty caSource and token
// disconnect it, which also removes the stored token.
func ConfigureBoxServices(ctx context.Context, box *mxcbox.Box, host, header, token, caSource string) error {
	if token != "" {
		if err := box.SetToken(token); err != nil {
			return fmt.Errorf("store the target token: %w", err)
		}
	}
	if caSource != "" {
		if err := box.SetServiceCA(caSource); err != nil {
			return fmt.Errorf("store the target certificate authority: %w", err)
		}
	}
	fields := []string{"base_host = " + tomlString(host)}
	for _, service := range []struct {
		name string
		port int
	}{{"computer_use", 8000}, {"browser", 8001}, {"terminal_use", 8002}} {
		fields = append(fields, fmt.Sprintf("%s_port = %d", service.name, service.port),
			fmt.Sprintf("%s_url = %s", service.name, tomlString(fmt.Sprintf("https://%s:%d", host, service.port))))
	}
	if token != "" {
		fields = append(fields, "auth_header = "+tomlString(header), "auth_token_file = "+tomlString(box.TokenPath()))
	}
	if caSource != "" {
		fields = append(fields, "ca_file = "+tomlString(box.ServiceCAPath()))
	}
	err := box.UpdateConfig(ctx, func(data []byte) ([]byte, error) {
		return replaceSectionFields(data, "services", managedServiceField, fields)
	})
	if err != nil {
		err = fmt.Errorf("configure the target of the sandbox: %w", err)
	}
	if token == "" {
		// Revoke the token even if the configuration could not be changed.
		return errors.Join(err, box.SetToken(""))
	}
	return err
}

func setBoxParser(ctx context.Context, box *mxcbox.Box, enabled bool) error {
	return box.UpdateConfig(ctx, func(data []byte) ([]byte, error) {
		return replaceSectionFields(data, "parser", parserEnabledField, []string{fmt.Sprintf("enabled = %t", enabled)})
	})
}

// tomlString relies on JSON strings being valid TOML basic strings.
func tomlString(value string) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}

// replaceSectionFields swaps the managed fields of one table and keeps every
// other line. The host writes the file, so fields never span lines.
func replaceSectionFields(data []byte, section string, managed *regexp.Regexp, fields []string) ([]byte, error) {
	var parsed map[string]any
	if err := toml.Unmarshal(data, &parsed); err != nil {
		return nil, errors.New("the sandbox configuration is not valid TOML")
	}
	var lines []string
	inside, found := false, false
	for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		header := strings.TrimSpace(line)
		if strings.HasPrefix(header, "[") {
			inside = header == "["+section+"]"
			lines = append(lines, line)
			if inside {
				found = true
				lines = append(lines, fields...)
			}
			continue
		}
		if !inside || !managed.MatchString(line) {
			lines = append(lines, line)
		}
	}
	if !found {
		return nil, fmt.Errorf("the sandbox configuration has no %s section", section)
	}
	updated := []byte(strings.Join(lines, "\n") + "\n")
	if err := toml.Unmarshal(updated, &parsed); err != nil {
		return nil, errors.New("the new sandbox configuration would not be valid TOML")
	}
	return updated, nil
}
