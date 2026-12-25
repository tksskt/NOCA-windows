# SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
# SPDX-License-Identifier: Apache-2.0

<#
.SYNOPSIS
Installs NOCA for the current user from the unpacked release package.
.DESCRIPTION
Checks every file against SHA256SUMS, copies the package to one folder and adds
that folder to the user's PATH. Administrator rights are not needed. Settings and
task records in %USERPROFILE%\.noca are never changed, also not by -Uninstall.
.PARAMETER Destination
Installation folder.
.PARAMETER SkipPath
Leaves PATH as it is.
.PARAMETER Uninstall
Removes the installed files and the PATH entry.
#>
[CmdletBinding()]
param(
    [string]$Destination = (Join-Path $env:LOCALAPPDATA 'Programs\NOCA'),
    [switch]$SkipPath,
    [switch]$Uninstall
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
$Destination = [IO.Path]::GetFullPath($Destination).TrimEnd('\')
$sums = 'SHA256SUMS'

function Read-Sums([string]$Folder) {
    $entries = [ordered]@{}
    foreach ($line in [IO.File]::ReadAllLines((Join-Path $Folder $sums))) {
        # Plain file names only, so that no entry can point outside the folder.
        if ($line -cnotmatch '^([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._-]*)$') { throw "$sums has an unexpected line." }
        $entries[$Matches[2]] = $Matches[1]
    }
    if (-not $entries.Contains('noca.exe')) { throw "$sums does not belong to a NOCA package." }
    $entries
}

function Edit-UserPath([bool]$Add) {
    # Through the registry: the .NET call would expand %VARIABLES% in other entries.
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
    try {
        $before = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
        $others = @($before -split ';' | Where-Object { $_ -and $_.TrimEnd('\') -ne $Destination })
        $after = if ($Add) { ($others + $Destination) -join ';' } else { $others -join ';' }
        $listed = @($before -split ';' | Where-Object { $_.TrimEnd('\') -eq $Destination }).Count -gt 0
        if ($listed -eq $Add) { return }
        $key.SetValue('Path', $after, 'ExpandString')
    } finally { $key.Close() }
    # Tells running programs, such as Explorer, that the variables changed.
    [Environment]::SetEnvironmentVariable('NOCA_INSTALL_NOTICE', $null, 'User')
}

function Assert-NotRunning {
    $program = Join-Path $Destination 'noca.exe'
    if (Get-Process -Name noca -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $program }) {
        throw 'NOCA is running. Stop it first: noca gateway stop; noca router stop'
    }
}

function Move-WhenFree([string]$From, [string]$To) {
    # A program that just ended, or a virus scanner, can hold the old file for a moment.
    for ($attempt = 1; ; $attempt++) {
        try { Move-Item -LiteralPath $From -Destination $To -Force; return }
        catch { if ($attempt -ge 50) { throw }; Start-Sleep -Milliseconds 200 }
    }
}

if ($Uninstall) {
    if (-not (Test-Path -LiteralPath (Join-Path $Destination $sums))) { throw "NOCA is not installed in $Destination." }
    Assert-NotRunning
    foreach ($name in @((Read-Sums $Destination).Keys) + $sums) {
        $path = Join-Path $Destination $name
        for ($attempt = 1; Test-Path -LiteralPath $path; $attempt++) {
            try { Remove-Item -LiteralPath $path -Force }
            catch { if ($attempt -ge 50) { throw }; Start-Sleep -Milliseconds 200 }
        }
    }
    # Other files in the folder are not ours; the folder then stays.
    if (-not (Get-ChildItem -LiteralPath $Destination -Force)) { Remove-Item -LiteralPath $Destination }
    if (-not $SkipPath) { Edit-UserPath $false }
    "Removed NOCA from $Destination. Settings in $env:USERPROFILE\.noca were kept."
    return
}

if (-not [Environment]::Is64BitOperatingSystem -or $env:PROCESSOR_ARCHITECTURE -eq 'ARM64' -or $env:PROCESSOR_ARCHITEW6432 -eq 'ARM64') {
    throw 'This package needs 64-bit Windows on an x64 processor.'
}
$files = Read-Sums $PSScriptRoot
foreach ($name in $files.Keys) {
    $actual = (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot $name) -Algorithm SHA256).Hash
    if ($actual -ne $files[$name]) { throw "$name is damaged or was changed." }
}
$signature = Get-AuthenticodeSignature -LiteralPath (Join-Path $PSScriptRoot 'noca.exe')
if ($signature.Status -notin 'Valid', 'NotSigned') { throw "The signature of noca.exe is not valid: $($signature.StatusMessage)" }
if ($signature.Status -eq 'NotSigned') { Write-Warning 'noca.exe is not signed. Install it only if you trust where the package came from.' }
if ((Test-Path -LiteralPath $Destination) -and (Get-ChildItem -LiteralPath $Destination -Force) -and
    -not (Test-Path -LiteralPath (Join-Path $Destination $sums))) {
    throw "$Destination holds other files. Choose an empty folder."
}
if ($PSScriptRoot.TrimEnd('\') -eq $Destination) { throw 'Unpack the package to another folder first.' }
Assert-NotRunning
$null = New-Item -ItemType Directory -Path $Destination -Force
# noca.exe goes first: it is the file that can be in use, and then nothing has changed yet.
$names = @('noca.exe') + @($files.Keys | Where-Object { $_ -ne 'noca.exe' }) + $sums
try {
    foreach ($name in $names) {
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination (Join-Path $Destination "$name.new") -Force
    }
    foreach ($name in $names) { Move-WhenFree (Join-Path $Destination "$name.new") (Join-Path $Destination $name) }
} finally {
    foreach ($name in $names) { Remove-Item -LiteralPath (Join-Path $Destination "$name.new") -Force -ErrorAction SilentlyContinue }
}
if (-not $SkipPath) { Edit-UserPath $true }
"Installed NOCA in $Destination."
if (-not $SkipPath) { 'Open a new terminal, then run: noca gateway start' }
