// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

package winproc

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

func TestMain(m *testing.M) {
	if os.Getenv("WINPROC_HELPER") == "wait" {
		_, _ = os.Stdin.Read(make([]byte, 1))
		return
	}
	os.Exit(m.Run())
}

func TestInspectReadsProgramAndStartEnvironment(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(self)
	child.Env = append(os.Environ(), "WINPROC_HELPER=wait", "Winproc_Value=C:\\データ dir=1")
	stdin, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	process, err := Inspect(child.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := filepath.EvalSymlinks(self)
	if got, _ := filepath.EvalSymlinks(process.Executable); got != want {
		t.Fatalf("Executable = %q, want %q", got, want)
	}
	if got := process.Environment["WINPROC_VALUE"]; got != "C:\\データ dir=1" {
		t.Fatalf("environment value = %q", got)
	}
	_ = stdin.Close()
	_ = child.Wait()
	if _, err := Inspect(child.Process.Pid); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Inspect after exit = %v, want not exist", err)
	}
}

func TestInspectSystemProcessIsForeign(t *testing.T) {
	if _, err := Inspect(4); !errors.Is(err, ErrForeign) {
		t.Fatalf("Inspect(4) = %v, want ErrForeign", err)
	}
}

func TestFileUsers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "データ.db")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	users, err := FileUsers(path)
	if err != nil || !slices.Equal(users, []int{os.Getpid()}) {
		t.Fatalf("FileUsers(open) = %v, %v", users, err)
	}
	_ = file.Close()
	if users, err = FileUsers(path); err != nil || len(users) != 0 {
		t.Fatalf("FileUsers(closed) = %v, %v", users, err)
	}
}

func TestListenerPIDs(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	if pids, err := ListenerPIDs(port); err != nil || !slices.Equal(pids, []int{os.Getpid()}) {
		t.Fatalf("ListenerPIDs(open) = %v, %v", pids, err)
	}
	_ = listener.Close()
	if pids, err := ListenerPIDs(port); err != nil || len(pids) != 0 {
		t.Fatalf("ListenerPIDs(closed) = %v, %v", pids, err)
	}
}
