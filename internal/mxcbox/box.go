// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

// Package mxcbox keeps the host folders of sandboxes that Microsoft MXC confines.
//
// Such a sandbox is a Windows process, not a container. It sees three folders:
//
//   - bundle: Python and the agent, read-only, shared by sandboxes
//   - control: configuration, trust material and start requests, read-only
//   - work: task state, logs and the agent's files, writable
//
// Only the host writes control, so the agent cannot change its own settings and
// the host never follows a path that the agent could replace. The host does not
// write to work.
package mxcbox

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/gofrs/flock"
	"go.yaml.in/yaml/v3"

	"github.com/NVIDIA/NOCA/internal/config"
	"github.com/NVIDIA/NOCA/internal/hostfs"
	"github.com/NVIDIA/NOCA/internal/inferenceendpoint"
	"github.com/NVIDIA/NOCA/internal/openshell"
	"github.com/NVIDIA/NOCA/internal/router"
	"github.com/NVIDIA/NOCA/internal/sandboxpkg"
)

const (
	recordFile   = "box.json"
	configFile   = "config.toml"
	callerPrefix = "sandbox:"
)

var boxName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

// Box is the set of host folders of one sandbox.
type Box struct {
	id, root, bundle string
}

// Host is implemented by runtimes whose sandboxes are Windows processes.
type Host interface {
	SandboxBox(id string) (*Box, error)
}

// For returns the host folders of a sandbox, or nil when the runtime's sandboxes
// are containers.
func For(runtime any, id string) (*Box, error) {
	host, ok := runtime.(Host)
	if !ok {
		return nil, nil
	}
	return host.SandboxBox(id)
}

func boxesDir() string { return filepath.Join(config.Dir(), "mxc", "sandboxes") }

func boxRoot(id string) (string, error) {
	if !boxName.MatchString(id) {
		return "", fmt.Errorf("invalid sandbox name %q", id)
	}
	return filepath.Join(boxesDir(), id), nil
}

type boxRecord struct {
	Bundle string `json:"bundle"`
}

// Open returns the folders of an existing sandbox.
func Open(id string) (*Box, error) {
	root, err := boxRoot(id)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(root, recordFile))
	if err != nil {
		return nil, fmt.Errorf("open the folders of sandbox %s: %w", id, err)
	}
	var record boxRecord
	if err := json.Unmarshal(data, &record); err != nil || !validHash(record.Bundle) {
		return nil, fmt.Errorf("the folder record of sandbox %s is damaged", id)
	}
	return newBox(id, root, record.Bundle)
}

// newBox resolves the real letter case, because sandbox policies compare it.
func newBox(id, root, bundleHash string) (*Box, error) {
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, err
	}
	bundle, err := filepath.EvalSymlinks(filepath.Join(bundlesDir(), bundleHash))
	if err != nil {
		return nil, fmt.Errorf("find the agent bundle of sandbox %s: %w", id, err)
	}
	return &Box{id: id, root: realRoot, bundle: bundle}, nil
}

func validHash(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32
}

func (b *Box) control(parts ...string) string {
	return filepath.Join(append([]string{b.root, "control"}, parts...)...)
}

func (b *Box) work(parts ...string) string {
	return filepath.Join(append([]string{b.root, "work"}, parts...)...)
}

// Python is the only program that the sandbox policy lets use the network.
func (b *Box) Python() string { return filepath.Join(b.bundle, pythonProgram) }

// ConfigPath is the agent configuration.
func (b *Box) ConfigPath() string { return b.control(configFile) }

// ServiceCAPath is the certificate authority of the linked target.
func (b *Box) ServiceCAPath() string { return b.control("service-ca.pem") }

// TokenPath is the access token of the linked target.
func (b *Box) TokenPath() string { return b.control("service-token") }

// MCPRegistryPath lists the MCP servers that the agent may use.
func (b *Box) MCPRegistryPath() string { return b.control("mcp-servers.yaml") }

// RunsDir holds the task state, written by the agent.
func (b *Box) RunsDir() string { return b.work("runs") }

// PackageDir holds what OpenShell needs to create the sandbox.
func (b *Box) PackageDir() string { return filepath.Join(b.root, "package") }

func (b *Box) skillsDir() string { return b.control("skills") }

// Create makes the folders of a new sandbox and returns the package directory
// for OpenShell. The caller removes the box when the sandbox is not created.
func Create(id, bundleFolder string) (*Box, string, error) {
	root, err := boxRoot(id)
	if err != nil {
		return nil, "", err
	}
	if err := requireUnused(id); err != nil {
		return nil, "", err
	}
	if err := hostfs.MkdirAll(root); err != nil {
		return nil, "", err
	}
	box, err := newBox(id, root, filepath.Base(bundleFolder))
	if err == nil {
		err = box.initialize()
	}
	if err != nil {
		return nil, "", errors.Join(fmt.Errorf("prepare the folders of sandbox %s: %w", id, err), Remove(id))
	}
	return box, box.PackageDir(), nil
}

// requireUnused protects the task state of a sandbox whose record was lost.
func requireUnused(id string) error {
	root, err := boxRoot(id)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(root); err == nil {
		return fmt.Errorf("folders of an earlier sandbox %s remain at %s; choose another name, or remove that folder", id, root)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (b *Box) initialize() error {
	for _, dir := range []string{b.control("launch"), b.skillsDir(), b.work(), b.PackageDir()} {
		if err := hostfs.MkdirAll(dir); err != nil {
			return err
		}
	}
	skills := filepath.Join(b.bundle, "Lib", "site-packages", "noca_agent", "skills")
	if _, err := os.Stat(skills); err == nil {
		if err := os.CopyFS(b.skillsDir(), os.DirFS(skills)); err != nil {
			return fmt.Errorf("copy packaged skills: %w", err)
		}
	}
	key, err := router.RegisterCaller(callerPrefix + b.id)
	if err != nil {
		return fmt.Errorf("give the sandbox access to the model router: %w", err)
	}
	files, err := sandboxpkg.EmbeddedFiles(sandboxpkg.PackageConfig{AgentRuntime: sandboxpkg.RuntimeNative})
	if err != nil {
		return err
	}
	settings := strings.NewReplacer(
		`"/app/.noca_runs"`, quote(b.RunsDir()),
		`"/sandbox/.noca/mcp/servers.yaml"`, quote(b.MCPRegistryPath()),
		`api_key = "dummy"`, `api_key = `+quote(key),
	).Replace(files["config.toml"])
	policy, err := b.policy()
	if err != nil {
		return err
	}
	driver, err := json.Marshal(map[string]any{"mxc": map[string]any{
		"command": []string{b.Python(), "-m", "noca_agent.windows_host", "--control", b.control(), "--work", b.work()},
		"cwd":     b.work(),
	}})
	if err != nil {
		return err
	}
	record, err := json.Marshal(boxRecord{Bundle: filepath.Base(b.bundle)})
	if err != nil {
		return err
	}
	environment := strings.Join([]string{
		// The sandbox proxy refuses loopback addresses, and the router is one.
		// OpenShell clears NO_PROXY, so the agent sets it from this value.
		"NOCA_NO_PROXY=" + inferenceendpoint.Host,
		"HOME=" + b.work(), "USERPROFILE=" + b.work(),
		"NOCA_SKILLS_DIR=" + b.skillsDir(),
		"NOCA_TASK_FILES=" + b.work("files"),
		"PYTHONUTF8=1",
	}, "\n") + "\n"
	for path, data := range map[string][]byte{
		b.ConfigPath():      []byte(settings),
		b.MCPRegistryPath(): []byte("servers: {}\n"),
		filepath.Join(b.PackageDir(), "policy.yaml"):              policy,
		filepath.Join(b.PackageDir(), sandboxpkg.SandboxEnvFile):  []byte(environment),
		filepath.Join(b.PackageDir(), openshell.DriverConfigFile): driver,
		filepath.Join(b.root, recordFile):                         record,
	} {
		if err := writeFile(path, data); err != nil {
			return err
		}
	}
	return nil
}

// quote writes a TOML and JSON string. Paths and keys need no other escapes.
func quote(value string) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}

func (b *Box) policy() ([]byte, error) {
	return yaml.Marshal(map[string]any{
		"version": 1,
		"filesystem_policy": map[string]any{
			"include_workdir": false,
			"read_only":       []string{b.bundle, b.control()},
			"read_write":      []string{b.work()},
		},
		// Targets and MCP servers are added when they are linked.
		"network_policies": map[string]any{},
		// OpenSSL loads user32.dll, which fails without graphical interface access.
		"ui": map[string]any{"allow_graphical_ui": true, "clipboard": "none", "allow_input_injection": false},
	})
}

// Remove deletes the folders and the router key of a sandbox that no longer
// exists. It does nothing for a container sandbox.
func Remove(id string) error {
	root, err := boxRoot(id)
	if err != nil {
		return nil // Container sandboxes can have other names.
	}
	if _, err := os.Lstat(root); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := router.RevokeCaller(callerPrefix + id); err != nil {
		return err
	}
	// Programs of the sandbox can hold files for a moment after it ends.
	if err := retry(func() error { return os.RemoveAll(root) }); err != nil {
		return fmt.Errorf("remove the folders of sandbox %s: %w", id, err)
	}
	return nil
}

// RemoveAll deletes the folders of every sandbox, after the gateway deleted the
// sandboxes themselves.
func RemoveAll() error {
	entries, err := os.ReadDir(boxesDir())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	for _, entry := range entries {
		err = errors.Join(err, Remove(entry.Name()))
	}
	return err
}

func retry(operation func() error) error {
	var err error
	for range 50 {
		if err = operation(); err == nil {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return err
}

// UpdateConfig replaces the agent configuration with the result of rewrite.
func (b *Box) UpdateConfig(ctx context.Context, rewrite func([]byte) ([]byte, error)) error {
	lock := flock.New(filepath.Join(b.root, ".config.lock"), flock.SetPermissions(0o600))
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if locked, err := lock.TryLockContext(ctx, 50*time.Millisecond); err != nil || !locked {
		return errors.Join(errors.New("another command is changing the sandbox configuration"), err)
	}
	defer func() { _ = lock.Unlock() }()
	before, err := os.ReadFile(b.ConfigPath())
	if err != nil {
		return err
	}
	after, err := rewrite(before)
	if err != nil || string(after) == string(before) {
		return err
	}
	return writeFile(b.ConfigPath(), after)
}

// AddSkill copies a checked skill folder to the skills of the agent.
func (b *Box) AddSkill(source string) (string, error) {
	target := filepath.Join(b.skillsDir(), filepath.Base(source))
	if err := os.Mkdir(target, 0o700); err != nil {
		return "", fmt.Errorf("add skill: %w", err)
	}
	if err := os.CopyFS(target, os.DirFS(source)); err != nil {
		return "", errors.Join(fmt.Errorf("add skill: %w", err), os.RemoveAll(target))
	}
	return target, nil
}

// SetServiceCA copies the certificate authority of the linked target.
func (b *Box) SetServiceCA(source string) error {
	data, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	return writeFile(b.ServiceCAPath(), data)
}

// SetToken stores the access token of the linked target, or removes it when the
// token is empty. Only this user and the sandbox can read the file.
func (b *Box) SetToken(token string) error {
	if token != "" {
		return writeFile(b.TokenPath(), []byte(token))
	}
	if err := os.Remove(b.TokenPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// SetMCPRegistry copies the MCP server list.
func (b *Box) SetMCPRegistry(source string) error {
	data, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	return writeFile(b.MCPRegistryPath(), data)
}

// AgentCommand is the command line that runs the agent in the sandbox.
func (b *Box) AgentCommand() []string {
	return []string{b.Python(), "-m", "noca_agent", "--config", b.ConfigPath(),
		"--mcp-registry", b.MCPRegistryPath(), "--state-dir", b.RunsDir()}
}

// RouterProbeCommand sends one request to the model router with the key and
// address from the agent configuration.
func (b *Box) RouterProbeCommand(model string) []string {
	return []string{b.Python(), "-m", "noca_agent.windows_host", "--work", b.work(), "--probe", b.ConfigPath(), "--model", model}
}

// LaunchStatusCommand asks the resident process about a start request.
func (b *Box) LaunchStatusCommand(id string) []string {
	return []string{b.Python(), "-m", "noca_agent.windows_host", "--work", b.work(), "--status", id}
}

// PingCommand succeeds when the sandbox can run programs.
func (b *Box) PingCommand() []string { return []string{b.Python(), "-I", "-c", "pass"} }

// ClearLaunches drops every start request, so that a sandbox that is started
// again does not repeat a request that its earlier run had already handled.
func (b *Box) ClearLaunches() error {
	entries, err := os.ReadDir(b.control("launch"))
	for _, entry := range entries {
		err = errors.Join(err, os.Remove(b.control("launch", entry.Name())))
	}
	return err
}

// RequestLaunch asks the resident process of the sandbox to start the agent.
// Windows ends everything that a sandbox exec started when that exec returns, so
// tasks must be children of the resident process.
func (b *Box) RequestLaunch(taskID string, agentArguments []string) (string, error) {
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	id := hex.EncodeToString(random)
	data, err := json.Marshal(map[string]any{"id": id, "task_id": taskID, "arguments": agentArguments})
	if err != nil {
		return "", err
	}
	b.pruneLaunches()
	return id, writeFile(b.control("launch", id+".json"), data)
}

// FinishLaunch removes a request that the resident process has handled. The
// request holds the task text, which must not stay behind.
func (b *Box) FinishLaunch(id string) error {
	if !validLaunchID(id) {
		return errors.New("invalid start request")
	}
	err := os.Remove(b.control("launch", id+".json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func validLaunchID(id string) bool {
	decoded, err := hex.DecodeString(id)
	return err == nil && len(decoded) == 16
}

// pruneLaunches drops requests of commands that were interrupted.
func (b *Box) pruneLaunches() {
	entries, err := os.ReadDir(b.control("launch"))
	if err != nil {
		return
	}
	for _, entry := range entries {
		if info, err := entry.Info(); err == nil && time.Since(info.ModTime()) > time.Hour {
			_ = os.Remove(b.control("launch", entry.Name()))
		}
	}
}

// writeFile replaces a private file in one step, so readers in the sandbox never
// see half of it.
func writeFile(path string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".write-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(file.Name()) }()
	err = hostfs.SecureFile(file, 0o600)
	if err == nil {
		_, err = file.Write(data)
	}
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	// A reader in the sandbox can block the replacement for a moment.
	return hostfs.Rename(file.Name(), path)
}
