<!--
SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
SPDX-License-Identifier: Apache-2.0
-->

# NOCA on Windows without WSL or Docker

This is an unofficial port of [NVIDIA/NOCA](https://github.com/NVIDIA/NOCA). It is
not made, supported or endorsed by NVIDIA. The Linux and macOS code is still in the
tree, but this port is tested on Windows only; use the original for other systems.

## Requirements

- Windows 11 on an x64 processor, with support for process containers. It was
  tested on Windows 11 Pro 26H2, build 26300. No administrator rights are needed.
- A model endpoint for the router.
- About 450 MB in `%USERPROFILE%\.noca`. The first `noca gateway start` downloads
  OpenShell v0.1.13 and Microsoft MXC 1.2.0 and checks both against fixed SHA-256
  values.

## Install

Unpack the release package and run its installer in PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

It checks the files against `SHA256SUMS`, copies them to
`%LOCALAPPDATA%\Programs\NOCA` and adds that folder to your `PATH`. `SHA256SUMS`
detects damage, not forgery: compare the SHA-256 of the package itself with a value
from a source you trust. To update, run `noca router stop`, then the new installer.
`-Uninstall` removes the program and keeps `%USERPROFILE%\.noca`.

## What is different

| Topic | On Windows |
|---|---|
| Sandbox | An AppContainer made by OpenShell with MXC, not a container. There is no image to build. |
| Agent | `noca-agent-windows-amd64.zip`, next to `noca.exe`. A release accepts only the bundle whose SHA-256 is built into `noca.exe`. |
| Credentials | Encrypted with DPAPI for your Windows account: `noca credentials configure`. |
| Router | Every sandbox has its own key, because all of them reach the router from the same address. |
| `task_command` | Runs Python source code, not Bash. The command can write only to the folder of its task. |
| Network isolation | Weaker than on Linux. See below. |
| Diagnostic data | MXC sends some to Microsoft. See below. |
| Gateway stop | Ends the sandboxes. See below. |

### Limits of the sandbox

The sandbox does not isolate the network as well as the one on Linux:

- **Programs in a sandbox can reach unrelated services on this computer**, without a
  rule that allows it. This includes services on `127.0.0.1` and on the computer's own
  LAN address, such as file sharing on port 445. While you use NOCA, stop databases
  and admin pages that need no sign-in, or give them a password.
- Direct connections to the internet and to another device on the LAN were refused in
  our tests on one computer. That is not a guarantee.
- The cause is a limit of OpenShell on Windows, not a setting. Its authors say that it
  is [not a production-qualified security boundary](https://github.com/ai-openshell/openshell/blob/windows/WINDOWS.md).

The sandbox limits the agent's own program. The browser and terminal that an agent uses
on the target can reach whatever the target can reach, as with the original NOCA.

### Diagnostic data sent to Microsoft

Running a sandbox makes MXC send required diagnostic data to Microsoft: the start and
end of a run, errors and program exits, with details such as exit codes, durations and
random identifiers. Microsoft's documentation says that it holds no commands,
credentials, user names or complete file paths.

No setting of NOCA or MXC turns this off in the release that NOCA downloads. If you
give this port to others, tell them about it. See
[MXC diagnostic data](https://github.com/microsoft/mxc/blob/v1.2.0/docs/telemetry.md)
and the [Microsoft Privacy Statement](https://privacy.microsoft.com/privacystatement).

### After the gateway stops

Sandboxes are programs of the gateway, so `noca gateway stop`, signing out and
restarting Windows end them. `noca gateway start` creates them again with their
settings, task records and target, and names the last task of each, which you can continue if it was unfinished:

```powershell
noca gateway start
noca task start <sandbox> --task-id <task>
```

Files that agent commands wrote to a task folder are not carried over.
`noca sandbox restore <sandbox>` repeats the step for one sandbox.

### This computer as the target

`noca vm add local --service-tag v0.0.2` installs NVIDIA's signed controllers for
your account and lets agents use the real screen, mouse, keyboard, browser and
PowerShell. Before you do:

- Commands run with your rights, and screenshots can show every monitor. They go to
  the model you configured. Use a separate computer or account where you can.
- The controllers listen on ports 8000 to 8002 on all addresses and require a token.
  If Windows Firewall asks, choose Cancel; sandboxes on this computer should not need
  the rule.
- An installed Chrome is used, with a profile of its own in `C:\noca-browsers`, so
  your open windows and sign-ins stay apart. Without Chrome, the first start downloads
  about 500 MB of Chromium to that folder.
- To use another Chromium browser, set the environment variable
  `BROWSER_EXECUTABLE_PATH` to its path and sign in to Windows again. Edge is not
  chosen for you, because it signs in to a new profile with your Microsoft account.
- The controller turns off parts of the browser's protection, such as certificate
  checks. Do not sign in to accounts that matter to you there.
- After a failed first installation, end the three `*_controller.exe` programs before
  you try again.

`noca vm services stop local` followed by `noca vm remove local` ends the services and
removes their scheduled task. Delete `C:\noca-browsers`, `%TEMP%\noca-services` and
`%USERPROFILE%\.config\browseruse` yourself. The browser controller downloads a few
browser extensions to the last one. Every stop also leaves about 115 MB in
`%TEMP%\_MEI*` folders.

### Give instructions on a screen

`noca tui` opens a screen in the terminal where you choose a target, type a task and
follow or stop it. Use Windows Terminal. In the older console window of a Japanese,
Chinese or Korean Windows, symbols take two columns and lines wrap.

Tasks started there wait for your approval of each command, and the screen cannot
give it. Use a second terminal:

```powershell
noca task feedback list <sandbox> --task-id <task>
noca task respond <sandbox> --task-id <task> --request-id <request> --decision approve
noca task start <sandbox> --task-id <task>
```

### Not available

- MCP servers, Codex and file uploads in Windows sandboxes. Skills can be added.
- `multiprocessing`, PowerShell and `cmd` inside `task_command`.
- Windows on Arm.

A sandbox can read the router's `/health` and `/metrics` without a key, which shows
model names and usage counts.

## Build a package

You need Go 1.26.12 and an unpacked 64-bit Python 3.12:

```powershell
python scripts\build_windows_release.py --python C:\path\to\python312 --version 0.1.0 --output dist
```

The package holds `noca.exe`, the agent bundle, an SPDX list of the contents of each,
the license texts, the installer and `SHA256SUMS`. Without `--sign-thumbprint`,
`noca.exe` is unsigned and Windows warns when it starts. The option takes a code
signing certificate from the current user's certificate store.

For a development build, `go build` leaves out the bundle's SHA-256.
`noca sandbox create` then prints the value and needs `--skip-image-verification`.

## Licenses

NOCA is under the Apache License 2.0; see [LICENSE](../LICENSE) and
[NOTICE](../NOTICE). Changed files carry a line that says so, and new files name the
port's contributors. `git diff --stat 0807956` lists every change from the original.
The license texts of the parts of `noca.exe` are in
`noca.exe.licenses.txt`; those of the agent's packages are inside the bundle. The license does
not cover NVIDIA's names and logos.
