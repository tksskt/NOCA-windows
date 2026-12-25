// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

package sandboxcfg

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"

	"github.com/NVIDIA/NOCA/internal/mxcbox"
	"github.com/NVIDIA/NOCA/internal/mxcbox/mxcboxtest"
)

type boxRunner struct {
	CommandRunner // A command in the sandbox would panic: the host edits the file.
	box           *mxcbox.Box
}

func (r boxRunner) SandboxBox(string) (*mxcbox.Box, error) { return r.box, nil }

func boxConfig(t *testing.T, box *mxcbox.Box) map[string]map[string]any {
	t.Helper()
	data, err := os.ReadFile(box.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Services, Parser, Limits map[string]any
		Models                   map[string]map[string]any
	}
	if err := toml.Unmarshal(data, &parsed); err != nil {
		t.Fatal(err)
	}
	return map[string]map[string]any{"services": parsed.Services, "parser": parsed.Parser, "limits": parsed.Limits, "default": parsed.Models["default"]}
}

func TestBoxTargetIsConnectedAndDisconnected(t *testing.T) {
	box, ctx := mxcboxtest.New(t, "box"), context.Background()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, []byte("certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := ConfigureBoxServices(ctx, box, "10.0.0.5", "Authorization", "target-secret", ca); err != nil {
			t.Fatal(err)
		}
	}
	services := boxConfig(t, box)["services"]
	if services["base_host"] != "10.0.0.5" || services["terminal_use_url"] != "https://10.0.0.5:8002" || services["auth_token_file"] != box.TokenPath() || services["ca_file"] != box.ServiceCAPath() {
		t.Fatalf("services=%v", services)
	}
	if data, _ := os.ReadFile(box.ConfigPath()); strings.Contains(string(data), "target-secret") {
		t.Fatal("the token is in the configuration")
	}
	if token, err := os.ReadFile(box.TokenPath()); err != nil || string(token) != "target-secret" {
		t.Fatalf("token err=%v", err)
	}
	if err := ConfigureBoxServices(ctx, box, DefaultToolServerBaseHost, "", "", ""); err != nil {
		t.Fatal(err)
	}
	services = boxConfig(t, box)["services"]
	if services["base_host"] != DefaultToolServerBaseHost || services["auth_token_file"] != nil || services["ca_file"] != nil {
		t.Fatalf("services=%v", services)
	}
	if _, err := os.Stat(box.TokenPath()); !os.IsNotExist(err) {
		t.Fatal("the token remains after the target was disconnected")
	}
}

func TestBoxConfigurationIsEditedOnTheHost(t *testing.T) {
	box, ctx := mxcboxtest.New(t, "box"), context.Background()
	runner := boxRunner{box: box}
	if err := SetSandboxParserEnabled(ctx, runner, "box", true); err != nil {
		t.Fatal(err)
	}
	if err := SyncModelProfiles(ctx, runner, "box", map[string]string{"noca/general": "local:model", "noca/planning": "local:model"}); err != nil {
		t.Fatal(err)
	}
	if err := ReconcileInferenceURLs(ctx, runner, "box", false); err != nil {
		t.Fatal(err)
	}
	settings := boxConfig(t, box)
	if settings["parser"]["enabled"] != true || settings["parser"]["model"] != "noca/parser" || settings["default"]["profile_model"] != "local:model" {
		t.Fatalf("settings=%v", settings)
	}
}
