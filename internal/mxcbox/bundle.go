// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

package mxcbox

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/NVIDIA/NOCA/internal/buildinfo"
	"github.com/NVIDIA/NOCA/internal/config"
	"github.com/NVIDIA/NOCA/internal/hostfs"
	"github.com/NVIDIA/NOCA/internal/openshell"
	"github.com/NVIDIA/NOCA/internal/sandboxpkg"
)

const (
	bundleManifest = "bundle.json"
	bundlePlatform = "windows-amd64"
	pythonProgram  = "python.exe"

	maxBundleFiles = 50_000
	maxBundleBytes = 2 << 30
)

// Packages supplies agent bundles in place of container images.
type Packages struct{}

// EnsureExtracted imports the bundle archive named by the base image setting.
func (Packages) EnsureExtracted(cfg sandboxpkg.PackageConfig) (sandboxpkg.ExtractedPackage, error) {
	if cfg.AgentRuntime != sandboxpkg.RuntimeNative {
		return sandboxpkg.ExtractedPackage{}, errors.New("only the native agent runtime is available on Windows")
	}
	// Check before the creation is recorded: undoing it removes the folders.
	if err := requireUnused(cfg.SandboxName); err != nil {
		return sandboxpkg.ExtractedPackage{}, err
	}
	hash, folder, err := importBundle(cfg.BaseImage)
	if err != nil {
		return sandboxpkg.ExtractedPackage{}, err
	}
	return sandboxpkg.ExtractedPackage{Name: openshell.WindowsSandboxPackage, Hash: hash, Path: folder}, nil
}

// PrepareSandbox makes the host folders of a new sandbox and returns its package.
func (Packages) PrepareSandbox(id string, pkg sandboxpkg.ExtractedPackage) (string, error) {
	_, packagePath, err := Create(id, pkg.Path)
	return packagePath, err
}

// VerifyBaseImage accepts only the bundle that this build of noca was released with.
func (Packages) VerifyBaseImage(_ context.Context, image string, _ map[string]string) (string, error) {
	hash, err := hashFile(image)
	if err != nil {
		return "", err
	}
	if buildinfo.AgentBundleSHA256 == "" {
		return "", fmt.Errorf("this build of noca does not name its agent bundle; compare SHA-256 %s with the one your build printed, then repeat with --skip-image-verification", hash)
	}
	if !strings.EqualFold(hash, buildinfo.AgentBundleSHA256) {
		return "", fmt.Errorf("the agent bundle has SHA-256 %s, but this release of noca belongs to %s; use the bundle of the same release", hash, buildinfo.AgentBundleSHA256)
	}
	return image, nil
}

type bundleIndex struct {
	Schema   int               `json:"schema"`
	Platform string            `json:"platform"`
	Python   string            `json:"python"`
	Files    map[string]string `json:"files"`
}

func bundlesDir() string { return filepath.Join(config.CacheDir(), "agent-bundles") }

// importBundle extracts an archive to a folder named after its hash and checks
// every file against the bundle's own index. The sandbox can only read it.
func importBundle(archivePath string) (string, string, error) {
	if !filepath.IsAbs(archivePath) {
		return "", "", errors.New("Windows sandboxes need an agent bundle; pass its path with --agent-image, for example C:\\Downloads\\noca-agent-windows-amd64.zip")
	}
	hash, err := hashFile(archivePath)
	if err != nil {
		return "", "", fmt.Errorf("read agent bundle: %w", err)
	}
	folder := filepath.Join(bundlesDir(), hash)
	if verifyBundle(folder) == nil {
		if err := hostfs.SecureForSandboxes(folder); err != nil {
			return "", "", err
		}
		return hash, folder, nil
	}
	if err := hostfs.MkdirAll(bundlesDir()); err != nil {
		return "", "", err
	}
	temporary, err := os.MkdirTemp(bundlesDir(), ".import-*")
	if err != nil {
		return "", "", err
	}
	defer func() { _ = os.RemoveAll(temporary) }()
	// Set the list first: the extracted files inherit it.
	if err := hostfs.SecureForSandboxes(temporary); err != nil {
		return "", "", err
	}
	if err := extractBundle(archivePath, temporary); err != nil {
		return "", "", fmt.Errorf("extract agent bundle: %w", err)
	}
	if err := verifyBundle(temporary); err != nil {
		return "", "", fmt.Errorf("check agent bundle: %w", err)
	}
	// Only a folder that failed the check above can be in the way.
	if err := os.RemoveAll(folder); err != nil {
		return "", "", fmt.Errorf("replace damaged agent bundle: %w", err)
	}
	if err := hostfs.Rename(temporary, folder); err != nil {
		return "", "", err
	}
	return hash, folder, nil
}

func extractBundle(archivePath, target string) error {
	reader, err := zip.OpenReader(archivePath)
	if err != nil {
		return err
	}
	defer func() { _ = reader.Close() }()
	if len(reader.File) > maxBundleFiles {
		return errors.New("too many files")
	}
	seen, remaining := map[string]struct{}{}, int64(maxBundleBytes)
	for _, entry := range reader.File {
		if !safeEntryName(entry.Name) || !entry.Mode().IsRegular() {
			return fmt.Errorf("unsafe entry %q", entry.Name)
		}
		folded := strings.ToLower(entry.Name)
		if _, duplicate := seen[folded]; duplicate {
			return fmt.Errorf("duplicate entry %q", entry.Name)
		}
		seen[folded] = struct{}{}
		written, err := extractEntry(entry, filepath.Join(target, filepath.FromSlash(entry.Name)), remaining)
		if err != nil {
			return fmt.Errorf("%s: %w", entry.Name, err)
		}
		remaining -= written
	}
	return nil
}

var entryPart = regexp.MustCompile(`^[A-Za-z0-9_.@+~!=, ()\-]+$`)

// safeEntryName accepts only plain relative names that Windows keeps as written.
func safeEntryName(name string) bool {
	if !fs.ValidPath(name) || name == "." || !filepath.IsLocal(filepath.FromSlash(name)) {
		return false
	}
	return !slices.ContainsFunc(strings.Split(name, "/"), func(part string) bool {
		return !entryPart.MatchString(part) || strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ")
	})
}

func extractEntry(entry *zip.File, target string, limit int64) (int64, error) {
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return 0, err
	}
	source, err := entry.Open()
	if err != nil {
		return 0, err
	}
	defer func() { _ = source.Close() }()
	file, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, err
	}
	written, err := io.Copy(file, io.LimitReader(source, limit+1))
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err == nil && written > limit {
		err = errors.New("archive expands beyond the size limit")
	}
	return written, err
}

// verifyBundle requires exactly the files in the index, with their hashes.
func verifyBundle(folder string) error {
	data, err := os.ReadFile(filepath.Join(folder, bundleManifest))
	if err != nil {
		return err
	}
	var index bundleIndex
	if err := json.Unmarshal(data, &index); err != nil {
		return fmt.Errorf("decode %s: %w", bundleManifest, err)
	}
	if index.Schema != 1 || index.Platform != bundlePlatform || index.Files[pythonProgram] == "" {
		return errors.New("not a NOCA agent bundle for this platform")
	}
	found := 0
	err = filepath.WalkDir(folder, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		relative, err := filepath.Rel(folder, path)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(relative)
		if name == bundleManifest {
			return nil
		}
		want, listed := index.Files[name]
		if !listed || !entry.Type().IsRegular() {
			return fmt.Errorf("unexpected file %q", name)
		}
		if got, err := hashFile(path); err != nil {
			return err
		} else if got != want {
			return fmt.Errorf("file %q does not match the index", name)
		}
		found++
		return nil
	})
	if err != nil {
		return err
	}
	if found != len(index.Files) {
		return errors.New("files listed in the index are missing")
	}
	return nil
}

func hashFile(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	sum := sha256.New()
	if _, err := io.Copy(sum, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}
