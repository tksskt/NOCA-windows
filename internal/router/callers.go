// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

package router

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gofrs/flock"

	"github.com/NVIDIA/NOCA/internal/config"
	"github.com/NVIDIA/NOCA/internal/hostfs"
)

// A caller key lets one sandbox use the router. Container sandboxes reach the
// router only through a proxy that checks their policy. A Windows sandbox shares
// the loopback interface with every other program on the computer, so there the
// router itself has to know who is calling.

var errUnknownCaller = errors.New("the router needs the key of a registered sandbox")

func callersPath() string { return filepath.Join(config.Dir(), "router-callers.json") }

func hashCallerKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

func loadCallers() (map[string]string, error) {
	callers := map[string]string{}
	data, err := os.ReadFile(callersPath())
	if errors.Is(err, os.ErrNotExist) {
		return callers, nil
	}
	if err == nil {
		err = json.Unmarshal(data, &callers)
	}
	if err != nil {
		return nil, fmt.Errorf("read router callers: %w", err)
	}
	return callers, nil
}

func updateCallers(change func(map[string]string)) error {
	if err := hostfs.MkdirAll(config.Dir()); err != nil {
		return err
	}
	lock := flock.New(callersPath()+".lock", flock.SetPermissions(0o600))
	if err := lock.Lock(); err != nil {
		return fmt.Errorf("lock router callers: %w", err)
	}
	defer func() { _ = lock.Unlock() }()
	callers, err := loadCallers()
	if err != nil {
		return err
	}
	change(callers)
	data, err := json.MarshalIndent(callers, "", "  ")
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(config.Dir(), ".router-callers-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(file.Name()) }()
	err = hostfs.SecureFile(file, 0o600)
	if err == nil {
		_, err = file.Write(append(data, '\n'))
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	// The router can hold the old file open for a moment.
	for attempt := 0; err == nil; attempt++ {
		if err = os.Rename(file.Name(), callersPath()); err == nil {
			return nil
		}
		if attempt < 20 {
			time.Sleep(50 * time.Millisecond)
			err = nil
		}
	}
	return fmt.Errorf("save router callers: %w", err)
}

// RegisterCaller creates the key of a caller and replaces an earlier one. The
// router keeps only its hash.
func RegisterCaller(name string) (string, error) {
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	key := "noca-" + hex.EncodeToString(random)
	return key, updateCallers(func(callers map[string]string) { callers[name] = hashCallerKey(key) })
}

// RevokeCaller makes the key of a caller useless at once.
func RevokeCaller(name string) error {
	return updateCallers(func(callers map[string]string) { delete(callers, name) })
}

// RequireCallers rejects model requests without the key of a registered caller.
func (p *Proxy) RequireCallers() { p.requireCallers = true }

func authorizeCaller(header string) error {
	key, bearer := strings.CutPrefix(header, "Bearer ")
	if !bearer || key == "" {
		return errUnknownCaller
	}
	callers, err := loadCallers()
	if err != nil {
		return errors.New("the router cannot read its list of callers")
	}
	hash := []byte(hashCallerKey(key))
	for _, known := range callers {
		if subtle.ConstantTimeCompare(hash, []byte(known)) == 1 {
			return nil
		}
	}
	return errUnknownCaller
}
