// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

package openshell

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/NVIDIA/NOCA/internal/buildinfo"
	"github.com/NVIDIA/NOCA/internal/config"
	"github.com/NVIDIA/NOCA/internal/hostfs"
)

// Version is the OpenShell release this host runs. Windows needs the first
// release with the built-in Microsoft MXC driver.
const Version = "v0.1.13"

const (
	windowsPlatform = "windows-amd64"
	// ArchiveDirEnv names a folder that already holds the pinned archives. They
	// pass the same hash checks as a download.
	ArchiveDirEnv = "NOCA_OPENSHELL_ARCHIVE_DIR"

	CLIProgram        = "openshell.exe"
	GatewayProgram    = "openshell-gateway.exe"
	SupervisorProgram = "openshell-supervisor.exe"
	BoundaryProgram   = "openshell-windows-sandbox.exe"
	MXCProgram        = "wxc-exec.exe"
)

// windowsArchive is one pinned release archive and the programs taken from it.
type windowsArchive struct {
	filename, url, sha256 string
	size                  int64
	programs              map[string]windowsProgram
}

type windowsProgram struct{ entry, sha256 string }

// The gateway finds its supervisor and boundary programs beside itself, so all
// programs share one folder.
var windowsArchives = []windowsArchive{{
	filename: "OpenShell-Windows-0.1.13-x64.zip",
	url:      "https://github.com/NVIDIA/OpenShell/releases/download/v0.1.13/OpenShell-Windows-0.1.13-x64.zip",
	sha256:   "81bbf3a422adbeb8e4b1c9d85aef7ccf625769efd8c92edb5b119ecb75c14495",
	size:     60544175,
	programs: map[string]windowsProgram{
		CLIProgram:        {"OpenShell-Windows-0.1.13-x64/bin/openshell.exe", "9491cbfffbbbf7887790ba2a010b18ea06edb6867ef3c9f14ba3857c0d594fa1"},
		GatewayProgram:    {"OpenShell-Windows-0.1.13-x64/bin/openshell-gateway.exe", "fa52af9c5295d87da21422c8633a007503fadf9abb0b10436eb4e883221de59d"},
		SupervisorProgram: {"OpenShell-Windows-0.1.13-x64/bin/openshell-supervisor.exe", "0304ac560431c16d6c85b440fe3002ca7d1aca818ce37d486bd63169d81c2d2e"},
		BoundaryProgram:   {"OpenShell-Windows-0.1.13-x64/bin/openshell-windows-sandbox.exe", "bd983b56d94ba91cff926b4f3b3726f60b240493ab183e497aa4cd97709281c2"},
	},
}, {
	// The archive holds every platform with symbols; one program is kept.
	filename: "mxc-release-binaries.zip",
	url:      "https://github.com/microsoft/mxc/releases/download/v1.2.0/mxc-release-binaries.zip",
	sha256:   "0b90248f8bcf84e955ca411dd63b23892a114d5b8819d8c1506caebafa78c79f",
	size:     545366245,
	programs: map[string]windowsProgram{
		MXCProgram: {"x64/wxc-exec.exe", "9c2b91cee2a44e11b0b34a625effdbdfc241352385f720f2b309309289425f81"},
	},
}}

func hostCompatibility() (Compatibility, error) {
	cli := windowsArchives[0]
	return Compatibility{
		NOCAVersion: buildinfo.Version, OpenShellVersion: Version, SandboxPackage: WindowsSandboxPackage,
		Assets:    map[string]Asset{windowsPlatform: {Platform: windowsPlatform, Filename: cli.filename, URL: cli.url}},
		HostAlias: "127.0.0.1", PolicyReadMode: "base",
	}, nil
}

// verifiedTools remembers checked programs, because one command can start the
// CLI many times and hashing it dominates the run.
var verifiedTools sync.Map

// ensureHostTool returns the pinned program, installing its archive if needed.
func (r *Runtime) ensureHostTool(ctx context.Context, program string) (string, bool, error) {
	if r.asset.Platform != windowsPlatform { // Tests of other platforms.
		return "", false, nil
	}
	dir := config.OpenShellCacheDir(Version, windowsPlatform)
	target := filepath.Join(dir, program)
	if _, ok := verifiedTools.Load(target); ok {
		if _, err := os.Stat(target); err == nil {
			return target, true, nil
		}
	}
	for _, archive := range windowsArchives {
		if _, ok := archive.programs[program]; !ok {
			continue
		}
		if err := r.installWindowsArchive(ctx, dir, archive); err != nil {
			return "", true, err
		}
		verifiedTools.Store(target, struct{}{})
		return target, true, nil
	}
	return "", true, fmt.Errorf("unknown OpenShell program %q", program)
}

func (r *Runtime) installWindowsArchive(ctx context.Context, dir string, archive windowsArchive) error {
	missing := map[string]windowsProgram{}
	for name, program := range archive.programs {
		if got, err := hashFile(filepath.Join(dir, name)); err != nil || got != program.sha256 {
			missing[name] = program
		}
	}
	if len(missing) == 0 {
		return nil
	}
	if err := hostfs.MkdirAll(dir); err != nil {
		return err
	}
	if err := hostfs.Secure(dir, 0o700); err != nil {
		return err
	}
	source, cleanup, err := r.obtainWindowsArchive(ctx, dir, archive)
	if err != nil {
		return err
	}
	defer cleanup()
	return extractWindowsPrograms(source, dir, missing)
}

// obtainWindowsArchive returns a local archive whose hash matches the pin.
func (r *Runtime) obtainWindowsArchive(ctx context.Context, dir string, archive windowsArchive) (string, func(), error) {
	keep := func() {}
	if folder := strings.TrimSpace(os.Getenv(ArchiveDirEnv)); folder != "" {
		if !filepath.IsAbs(folder) {
			return "", keep, fmt.Errorf("%s must be an absolute path", ArchiveDirEnv)
		}
		local := filepath.Join(folder, archive.filename)
		got, err := hashFile(local)
		if err != nil {
			return "", keep, fmt.Errorf("read %s from %s: %w", archive.filename, ArchiveDirEnv, err)
		}
		if got != archive.sha256 {
			return "", keep, fmt.Errorf("%s does not match its pinned SHA-256", local)
		}
		return local, keep, nil
	}
	if r.stderr != nil {
		_, _ = fmt.Fprintf(r.stderr, "downloading %s (%d MB)\n", archive.filename, archive.size/1_000_000)
	}
	temporary, err := os.CreateTemp(dir, ".download-*")
	if err != nil {
		return "", keep, err
	}
	remove := func() { _ = os.Remove(temporary.Name()) }
	err = r.downloadTo(ctx, archive, temporary)
	if closeErr := temporary.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		var got string
		if got, err = hashFile(temporary.Name()); err == nil && got != archive.sha256 {
			err = errors.New("the file does not match its pinned SHA-256")
		}
	}
	if err != nil {
		remove()
		return "", keep, fmt.Errorf("download %s: %w", archive.filename, err)
	}
	return temporary.Name(), remove, nil
}

func (r *Runtime) downloadTo(ctx context.Context, archive windowsArchive, target io.Writer) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, archive.url, nil)
	if err != nil {
		return err
	}
	response, err := r.httpClient.Do(request)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d for %s", response.StatusCode, archive.url)
	}
	written, err := io.Copy(target, io.LimitReader(response.Body, archive.size+1))
	if err == nil && written != archive.size {
		err = fmt.Errorf("got %d bytes, want %d", written, archive.size)
	}
	return err
}

func extractWindowsPrograms(archivePath, dir string, programs map[string]windowsProgram) error {
	reader, err := zip.OpenReader(archivePath)
	if err != nil {
		return fmt.Errorf("open %s: %w", filepath.Base(archivePath), err)
	}
	defer func() { _ = reader.Close() }()
	for name, program := range programs {
		if err := extractWindowsProgram(&reader.Reader, dir, name, program); err != nil {
			return fmt.Errorf("install %s: %w", name, err)
		}
	}
	return nil
}

func extractWindowsProgram(reader *zip.Reader, dir, name string, program windowsProgram) error {
	entry, err := reader.Open(path.Clean(program.entry))
	if err != nil {
		return err
	}
	defer func() { _ = entry.Close() }()
	temporary, err := os.CreateTemp(dir, ".program-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(temporary.Name()) }()
	_, err = io.Copy(temporary, entry)
	if closeErr := temporary.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if got, err := hashFile(temporary.Name()); err != nil {
		return err
	} else if got != program.sha256 {
		return errors.New("the program does not match its pinned SHA-256")
	}
	return renameWhenScanned(temporary.Name(), filepath.Join(dir, name))
}

// renameWhenScanned retries for a moment, because virus scanners open a new
// program right after it is written.
func renameWhenScanned(from, to string) error {
	var err error
	for range 20 {
		if err = os.Rename(from, to); err == nil {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return err
}
