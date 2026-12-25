# SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
# SPDX-License-Identifier: Apache-2.0

"""Build the Windows release package: noca.exe, its agent bundle and an installer.

    python scripts/build_windows_release.py --python C:\\path\\to\\python312 --version 0.1.0 --output dist

noca.exe carries the SHA-256 of the bundle, so signing noca.exe covers both. To
sign, pass --sign-thumbprint with a code signing certificate from the current
user's certificate store; without it the program is unsigned and Windows warns.
Needs Go on PATH, or --go. Nothing is uploaded.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import zipfile

from build_windows_agent_bundle import REPOSITORY, build as build_bundle

MODULE = "github.com/NVIDIA/NOCA/internal/buildinfo"
DOCUMENTS = ("LICENSE", "NOTICE", "THIRD-PARTY.txt", "THIRD_PARTY_NOTICES.md", "THIRD_PARTY_DEPENDENCIES.csv")


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def build_program(go: str, target: Path, version: str, bundle: Path) -> None:
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPOSITORY, check=True, capture_output=True, text=True).stdout.strip()
    if subprocess.run(["git", "status", "--porcelain"], cwd=REPOSITORY, check=True, capture_output=True, text=True).stdout.strip():
        commit += "-modified"
    values = {"Version": version, "Commit": commit, "Date": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
              "AgentBundleSHA256": sha256(bundle)}
    flags = " ".join(["-s", "-w", *(f"-X {MODULE}.{name}={value}" for name, value in values.items())])
    subprocess.run([go, "build", "-trimpath", "-ldflags", flags, "-o", str(target), "."], cwd=REPOSITORY, check=True,
                   env=os.environ | {"GOOS": "windows", "GOARCH": "amd64", "CGO_ENABLED": "0"})


def sign(program: Path, thumbprint: str, timestamp: str) -> None:
    if not re.fullmatch(r"[0-9A-Fa-f]{40}", thumbprint):
        raise SystemExit("--sign-thumbprint must be the 40 digits of a certificate thumbprint")
    script = ("$ErrorActionPreference = 'Stop'; $certificate = Get-Item ('Cert:\\CurrentUser\\My\\' + $env:SIGN_WITH); "
              "$result = Set-AuthenticodeSignature -LiteralPath $env:SIGN_FILE -Certificate $certificate "
              "-HashAlgorithm SHA256 -TimestampServer $env:SIGN_TIME; if ($result.Status -ne 'Valid') { throw $result.StatusMessage }")
    subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script], check=True,
                   env=os.environ | {"SIGN_WITH": thumbprint, "SIGN_FILE": str(program), "SIGN_TIME": timestamp})


def program_licenses(modules: list[tuple[str, str]], toolchain: str) -> str:
    """Join the license texts of everything inside noca.exe; stop if one is missing."""
    texts = REPOSITORY / "third_party" / "licenses"
    folders = [texts / "go-stdlib" / toolchain, *sorted((texts / "vendor").iterdir())]
    for name, version in modules:
        found = [folder for folder in (texts / "go" / f"{name}@{version}", texts / "go" / name) if folder.is_dir()]
        if not found:
            raise SystemExit(f"no license text for {name} {version} in {texts / 'go'}")
        folders.append(found[0])
    parts = []
    for folder in folders:
        files = [path for path in sorted(folder.rglob("*")) if path.is_file()]
        if not files:
            raise SystemExit(f"no license text in {folder}")
        parts += [f"{'=' * 78}\n{path.relative_to(texts).as_posix()}\n{'=' * 78}\n\n{path.read_text(encoding='utf-8')}\n" for path in files]
    return "\n".join(parts)


def program_modules(go: str, program: Path) -> tuple[list[tuple[str, str]], str]:
    """Return the modules and the Go version that noca.exe records itself."""
    listing = subprocess.run([go, "version", "-m", str(program)], check=True, capture_output=True, text=True).stdout.splitlines()
    modules = [(fields[1], fields[2]) for line in listing if (fields := line.split()) and fields[0] == "dep"]
    return modules, listing[0].rsplit(" ", 1)[-1]


def program_bill_of_materials(program: Path, version: str, modules: list[tuple[str, str]], toolchain: str) -> dict:
    """Describe noca.exe as an SPDX 2.3 document."""
    digest = sha256(program)

    def entry(ident: str, name: str, release: str, purpose: str, **fields) -> dict:
        return {"SPDXID": ident, "name": name, "versionInfo": release, "primaryPackagePurpose": purpose,
                "downloadLocation": "NOASSERTION", "filesAnalyzed": False, "licenseConcluded": "NOASSERTION",
                "licenseDeclared": "NOASSERTION", "copyrightText": "NOASSERTION", **fields}

    packages = [entry("SPDXRef-Program", "noca.exe", version, "APPLICATION", checksums=[{"algorithm": "SHA256", "checksumValue": digest}]),
                entry("SPDXRef-Go", "Go standard library", toolchain, "LIBRARY")]
    packages += [entry(f"SPDXRef-Module-{number}", name, release, "LIBRARY",
                       externalRefs=[{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                                      "referenceLocator": f"pkg:golang/{name}@{release}"}])
                 for number, (name, release) in enumerate(modules, 1)]
    return {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": "noca.exe",
            "documentNamespace": f"https://spdx.org/spdxdocs/noca.exe-{digest}",
            "creationInfo": {"created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                             "creators": ["Tool: build_windows_release.py"]},
            "packages": packages,
            "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-Program", "relationshipType": "DESCRIBES"}]
            + [{"spdxElementId": "SPDXRef-Program", "relatedSpdxElement": item["SPDXID"], "relationshipType": "CONTAINS"}
               for item in packages[1:]]}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", required=True)
    parser.add_argument("--python", type=Path, help="unpacked 64-bit Python 3.12 folder to include in a new bundle")
    parser.add_argument("--bundle", type=Path, help="use this agent bundle instead of building one")
    parser.add_argument("--go", default="go")
    parser.add_argument("--output", type=Path, default=Path("dist"))
    parser.add_argument("--sign-thumbprint", help="code signing certificate in the current user's store")
    parser.add_argument("--timestamp-server", default="http://timestamp.digicert.com")
    options = parser.parse_args()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?", options.version):
        parser.error("--version must look like 1.2.3")
    if (options.python is None) == (options.bundle is None):
        parser.error("pass either --python or --bundle")
    output = options.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    go = shutil.which(options.go) or options.go
    with tempfile.TemporaryDirectory(prefix="noca-release-", dir=output) as temporary:
        folder = Path(temporary) / "package"
        folder.mkdir()
        bundle = options.bundle.resolve() if options.bundle else build_bundle(options.python.resolve(), folder, [])
        packaged = folder / "noca-agent-windows-amd64.zip"
        for suffix in ("", ".spdx.json"):
            if bundle != packaged:
                shutil.copy2(f"{bundle}{suffix}", f"{packaged}{suffix}")
        program = folder / "noca.exe"
        build_program(go, program, options.version, packaged)
        if options.sign_thumbprint:
            sign(program, options.sign_thumbprint, options.timestamp_server)
        modules, toolchain = program_modules(go, program)
        (folder / "noca.exe.licenses.txt").write_text(program_licenses(modules, toolchain), encoding="utf-8", newline="\n")
        (folder / "noca.exe.spdx.json").write_text(
            json.dumps(program_bill_of_materials(program, options.version, modules, toolchain), indent=1) + "\n", encoding="utf-8", newline="\n")
        for name in DOCUMENTS:
            shutil.copy2(REPOSITORY / name, folder / name)
        shutil.copy2(REPOSITORY / "scripts" / "install.ps1", folder / "install.ps1")
        files = sorted(path for path in folder.iterdir() if path.is_file())
        (folder / "SHA256SUMS").write_text("".join(f"{sha256(path)}  {path.name}\n" for path in files), encoding="ascii", newline="\n")
        partial = Path(temporary) / "release.zip"
        with zipfile.ZipFile(partial, "w", zipfile.ZIP_DEFLATED) as archive:
            for path in [*files, folder / "SHA256SUMS"]:
                archive.write(path, path.name, zipfile.ZIP_STORED if path.suffix == ".zip" else None)
        target = output / f"noca-{options.version}-windows-amd64.zip"
        os.replace(partial, target)
    Path(f"{target}.sha256").write_text(f"{sha256(target)}  {target.name}\n", encoding="ascii", newline="\n")
    print(f"{sha256(target)}  {target}")
    if not options.sign_thumbprint:
        print("noca.exe is not signed")


if __name__ == "__main__":
    main()
