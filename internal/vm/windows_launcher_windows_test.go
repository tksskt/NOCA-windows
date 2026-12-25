// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors.
// SPDX-License-Identifier: Apache-2.0

package vm

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestWindowsLauncherChoosesBrowser(t *testing.T) {
	const chrome = `Google\Chrome\Application\chrome.exe`
	const edge = `Microsoft\Edge\Application\msedge.exe`
	for _, tt := range []struct {
		name        string
		files       []string
		set         string
		wantBrowser string
		wantProfile string
	}{
		{name: "chrome", files: []string{`pf\` + chrome}, wantBrowser: `pf\` + chrome, wantProfile: `root\profile\chrome`},
		{name: "chrome of the user", files: []string{`local\` + chrome}, wantBrowser: `local\` + chrome, wantProfile: `root\profile\chrome`},
		{name: "edge signs in by itself", files: []string{`pf86\` + edge}},
		{name: "chromium already downloaded", files: []string{`pf\` + chrome, `root\chromium\chrome-win\chrome.exe`}},
		{name: "set by the user", files: []string{`pf\` + chrome}, set: `own\browser.exe`, wantBrowser: `own\browser.exe`},
		{name: "none"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "a folder (x86)")
			write := func(name, body string) {
				path := filepath.Join(dir, name)
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range tt.files {
				write(name, "")
			}
			// Windows sets the program folders again for each process it starts.
			write("launcher.cmd", strings.NewReplacer("%ProgramFiles%", "%TEST_PF%", "%ProgramFiles(x86)%", "%TEST_PF86%").Replace(windowsLauncherScript()))
			write("run_executables.bat", "@echo browser=[%BROWSER_EXECUTABLE_PATH%] profile=[%BROWSER_USER_DATA_DIR%]\r\n@exit /b 7\r\n")

			absolute := func(name string) string {
				if name == "" {
					return ""
				}
				return filepath.Join(dir, name)
			}
			cmd := exec.Command("cmd.exe", "/d", "/c", "launcher.cmd")
			cmd.Dir = dir
			for _, entry := range os.Environ() {
				name, _, _ := strings.Cut(strings.ToUpper(entry), "=")
				switch name {
				case "NODEFAULTCURRENTDIRECTORYINEXEPATH", "LOCALAPPDATA", "NOCA_BROWSER_ROOT", "BROWSER_EXECUTABLE_PATH", "BROWSER_USER_DATA_DIR":
				default:
					cmd.Env = append(cmd.Env, entry)
				}
			}
			cmd.Env = append(cmd.Env, "TEST_PF="+absolute("pf"), "TEST_PF86="+absolute("pf86"),
				"LOCALAPPDATA="+absolute("local"), "NOCA_BROWSER_ROOT="+absolute("root"))
			if tt.set != "" {
				cmd.Env = append(cmd.Env, "BROWSER_EXECUTABLE_PATH="+absolute(tt.set))
			}
			out, err := cmd.CombinedOutput()
			if code := cmd.ProcessState.ExitCode(); code != 7 {
				t.Fatalf("exit code = %d, %v, output = %s", code, err, out)
			}
			log, err := os.ReadFile(filepath.Join(dir, "noca-services.log"))
			if err != nil {
				t.Fatal(err)
			}
			want := "browser=[" + absolute(tt.wantBrowser) + "] profile=[" + absolute(tt.wantProfile) + "]"
			if !strings.Contains(string(log), want) {
				t.Fatalf("log = %s\nwant %s", log, want)
			}
		})
	}
}
