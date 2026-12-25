# SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
# SPDX-License-Identifier: Apache-2.0

"""Build the Windows agent bundle: Python 3.12, locked dependencies and noca_agent.

    python scripts/build_windows_agent_bundle.py --python C:\\path\\to\\python312 --output dist

The bundle takes the place of the Linux agent image. Dependencies come from
agent/uv.lock with their hashes; pip downloads them from PyPI or its own cache.
Run this with Python 3.12 or later that has pip. Nothing outside --output is changed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import zipfile

AGENT = Path(__file__).resolve().parents[1] / "agent"
MANIFEST = "bundle.json"
# Development files and tools that the agent never loads.
PYTHON_PARTS = ("DLLs", "Lib", "LICENSE.txt", "python.exe", "python3.dll", "python312.dll",
                "vcruntime140.dll", "vcruntime140_1.dll")
UNUSED = {"__pycache__", "ensurepip", "idlelib", "lib2to3", "site-packages", "test", "tkinter", "turtledemo"}
UNUSED_DLLS = {"_tkinter.pyd", "tcl86t.dll", "tk86t.dll"}
TARGET = {"sys_platform": "win32", "platform_system": "Windows", "python_full_version": "3.12.0",
          "platform_python_implementation": "CPython", "implementation_name": "cpython",
          "os_name": "nt", "platform_machine": "AMD64"}


def applies(marker: str | None) -> bool:
    """Evaluate the simple and/or comparisons that uv writes, for the target."""
    if not marker:
        return True

    def compare(match: re.Match) -> str:
        name, operator, value = match.groups()
        if name not in TARGET:
            raise SystemExit(f"unsupported dependency marker: {marker}")
        left, right = TARGET[name], value
        if name == "python_full_version":
            left, right = (tuple(map(int, (text + ".0.0").split(".")[:3])) for text in (left, right))
        return str({"==": left == right, "!=": left != right, "<": left < right, "<=": left <= right,
                    ">": left > right, ">=": left >= right}[operator])

    text = re.sub(r"(\w+)\s*(==|!=|<=|>=|<|>)\s*'([^']*)'", compare, marker)
    if not re.fullmatch(r"(True|False|and|or|\(|\)|\s)+", text):
        raise SystemExit(f"unsupported dependency marker: {marker}")
    return eval(text, {"__builtins__": {}})  # Only the literals checked above remain.


def requirements(lock: Path) -> str:
    packages: dict[str, dict] = {}
    for package in tomllib.loads(lock.read_text(encoding="utf-8"))["package"]:
        if package["name"] in packages:
            raise SystemExit(f"{package['name']} is locked in more than one version")
        packages[package["name"]] = package
    pending, seen = [("noca-agent", ())], set()
    while pending:
        name, extras = pending.pop()
        if (name, extras) in seen:
            continue
        seen.add((name, extras))
        package = packages[name]
        dependencies = list(package.get("dependencies", []))
        for extra in extras:
            dependencies += package.get("optional-dependencies", {}).get(extra, [])
        pending += [(item["name"], tuple(item.get("extra", ()))) for item in dependencies if applies(item.get("marker"))]
    lines = []
    for name in sorted({name for name, _ in seen} - {"noca-agent"}):
        hashes = " ".join("--hash=" + wheel["hash"] for wheel in packages[name].get("wheels", []))
        lines.append(f"{name}=={packages[name]['version']} {hashes}")
    return "\n".join(lines) + "\n"


def copy_python(source: Path, root: Path) -> None:
    for name in PYTHON_PARTS:
        origin = source / name
        if origin.is_dir():
            shutil.copytree(origin, root / name, ignore=lambda _, names: UNUSED.union(UNUSED_DLLS).intersection(names))
        elif origin.is_file():
            shutil.copy2(origin, root / name)
        elif name not in ("LICENSE.txt", "vcruntime140_1.dll"):
            raise SystemExit(f"{source} is not a complete Python 3.12 folder: {name} is missing")
    # This file fixes the import path: environment variables, the registry and
    # the working directory cannot add modules.
    (root / "python312._pth").write_text("Lib\nDLLs\nLib\\site-packages\nimport site\n", encoding="ascii")


def build(python: Path, output: Path, pip_arguments: list[str]) -> Path:
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="noca-bundle-", dir=output) as temporary:
        work, root = Path(temporary), Path(temporary) / "bundle"
        root.mkdir()
        copy_python(python, root)
        packages = root / "Lib" / "site-packages"
        (work / "requirements.txt").write_text(requirements(AGENT / "uv.lock"), encoding="utf-8")
        subprocess.run([sys.executable, "-m", "pip", "install", "--isolated", "--disable-pip-version-check",
                        "--no-warn-script-location", "--no-deps", "--no-compile", "--require-hashes",
                        "--only-binary", ":all:", "--platform", "win_amd64", "--python-version", "3.12",
                        "--implementation", "cp", "--target", str(packages), *pip_arguments,
                        "-r", str(work / "requirements.txt")], check=True)
        shutil.rmtree(packages / "bin", ignore_errors=True)
        shutil.copytree(AGENT / "src" / "noca_agent", packages / "noca_agent",
                        ignore=shutil.ignore_patterns("__pycache__"))
        for name in ("LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md"):
            shutil.copy2(AGENT / name, root / f"noca-{name}")
        executable = root / "python.exe"
        # The sandbox cannot write here, so ship the compiled files as well.
        subprocess.run([executable, "-m", "compileall", "-q", "-j", "0", "--invalidation-mode", "unchecked-hash",
                        "-s", str(root), "-x", r"[\\/](lib2to3|bad_\w+)[\\/]", str(root / "Lib")], check=False)
        version = subprocess.run([executable, "-c", "import sys, noca_agent.cli; print(sys.version.split()[0])"],
                                 check=True, capture_output=True, text=True, cwd=root).stdout.strip()
        if not version.startswith("3.12."):
            raise SystemExit(f"the bundle needs Python 3.12, not {version}")
        files = {path.relative_to(root).as_posix(): path for path in sorted(root.rglob("*")) if path.is_file()}
        manifest = {"schema": 1, "platform": "windows-amd64", "python": version,
                    "files": {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in files.items()}}
        (root / MANIFEST).write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        partial = work / "bundle.zip"
        with zipfile.ZipFile(partial, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
            for name, path in {MANIFEST: root / MANIFEST, **files}.items():
                # Fixed dates keep the archive identical for identical content.
                entry = zipfile.ZipInfo(str(PurePosixPath(name)), (2026, 1, 1, 0, 0, 0))
                entry.compress_type = zipfile.ZIP_DEFLATED
                archive.writestr(entry, path.read_bytes())
        target = output / "noca-agent-windows-amd64.zip"
        os.replace(partial, target)
    return target


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--python", type=Path, required=True, help="unpacked 64-bit Python 3.12 folder to include")
    parser.add_argument("--output", type=Path, default=Path("dist"))
    parser.add_argument("--pip-argument", action="append", default=[], metavar="ARG",
                        help="extra pip install argument, for example --pip-argument=--no-index")
    arguments = parser.parse_args()
    target = build(arguments.python.resolve(), arguments.output.resolve(), arguments.pip_argument)
    print(f"{hashlib.sha256(target.read_bytes()).hexdigest()}  {target}")


if __name__ == "__main__":
    main()
