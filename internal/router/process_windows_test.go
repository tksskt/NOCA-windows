// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

package router

import (
	"bufio"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

const helperVariable = "NOCA_ROUTER_STOP_HELPER"

// TestStopHelper is not a test: the tests below run it as a separate process.
func TestStopHelper(t *testing.T) {
	mode := os.Getenv(helperVariable)
	if mode == "" {
		t.Skip("helper process")
	}
	if mode == "graceful" {
		requested, release, err := StopRequests()
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		_, _ = os.Stdout.WriteString("ready\n")
		<-requested
		_, _ = os.Stdout.WriteString("graceful\n")
		return
	}
	_, _ = os.Stdout.WriteString("ready\n")
	time.Sleep(time.Minute)
}

func startHelper(t *testing.T, mode string) (*exec.Cmd, *bufio.Reader) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestStopHelper$", "-test.v")
	cmd.Env = append(os.Environ(), helperVariable+"="+mode)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	reader := bufio.NewReader(out)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("helper ended early: %v", err)
		}
		if strings.TrimSpace(line) == "ready" {
			return cmd, reader
		}
	}
}

func TestKillPIDLetsRouterFinish(t *testing.T) {
	cmd, reader := startHelper(t, "graceful")
	pid := cmd.Process.Pid
	if !processAlive(pid) {
		t.Fatal("running process reported dead")
	}
	if !(&Supervisor{}).killPID(pid) {
		t.Fatal("stop request failed")
	}
	if line, err := reader.ReadString('\n'); err != nil || strings.TrimSpace(line) != "graceful" {
		t.Fatalf("process was terminated instead of asked: %q %v", line, err)
	}
	if processAlive(pid) {
		t.Fatal("stopped process reported alive")
	}
}

func TestKillPIDEndsProcessWithoutStopEvent(t *testing.T) {
	cmd, _ := startHelper(t, "stuck")
	if !(&Supervisor{}).killPID(cmd.Process.Pid) || processAlive(cmd.Process.Pid) {
		t.Fatal("process survived")
	}
}

func TestListenerPIDFindsBothAddressFamilies(t *testing.T) {
	for _, address := range []string{"127.0.0.1:0", "[::1]:0"} {
		listener, err := net.Listen("tcp", address)
		if err != nil {
			t.Logf("skip %s: %v", address, err)
			continue
		}
		port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
		if pid, err := listenerPID(port); err != nil || pid != os.Getpid() {
			t.Fatalf("listenerPID(%s) = %d, %v", address, pid, err)
		}
		_ = listener.Close()
		if pid, err := listenerPID(port); err == nil {
			t.Fatalf("closed port still owned by %d", pid)
		}
	}
}

func TestSpawnRefusesPortSharedWithWildcardListener(t *testing.T) {
	if os.Getenv("NOCA_TEST_WILDCARD_LISTENER") == "" {
		t.Skip("set NOCA_TEST_WILDCARD_LISTENER=1 to listen on every address; Windows Firewall then adds a rule for the test program")
	}
	listener, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	s, _ := newTestSupervisor(t)
	s.ListenAddr = "127.0.0.1:" + strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	if err := s.EnsureRunning(); err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("EnsureRunning() = %v", err)
	}
}
