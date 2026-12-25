"""Reproducible Windows x64 CPython 3.7.17 build orchestrator from pinned source.

Compatible with Python 3.7+ using only the standard library. Never downloads a
prebuilt CPython interpreter and never modifies historical 3.7.9 release assets.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import tarfile
import urllib.request
from pathlib import Path, PurePosixPath
from typing import Dict, Optional, Sequence, Tuple

from validate_manifest import ManifestError, read_json, sha256_file, validate_manifest

SKIP_DIRS = {"__pycache__", ".git"}
REQUIRED_INSTALL_FILES = (
    "python.exe",
    "pythonw.exe",
    "python3.dll",
    "python37.dll",
    "vcruntime140.dll",
)
OPTIONAL_INSTALL_FILES = (
    "vcruntime140_1.dll",
    "vcruntime140_threads.dll",
)
REQUIRED_DLLS_FILES = ("_sqlite3.pyd", "sqlite3.dll", "_bz2.pyd", "_lzma.pyd")
REQUIRED_OPENSSL_DLLS = ("_ssl.pyd", "_hashlib.pyd")
REQUIRED_LIBS_FILES = ("python37.lib",)
REQUIRED_VENV_LAUNCHERS = (
    ("venvlauncher.exe", "python.exe"),
    ("venvwlauncher.exe", "pythonw.exe"),
)


def safe_extract_tar(archive_path: Path, destination: Path) -> Path:
    """Safely extract a tar archive, rejecting traversal, links, and devices.

    Returns the single top-level directory inside the archive.
    """
    destination.mkdir(parents=True, exist_ok=True)
    dest_root = destination.resolve()
    top_levels = set()
    with tarfile.open(archive_path, "r:*") as archive:
        for member in archive.getmembers():
            posix = PurePosixPath(member.name)
            if posix.is_absolute() or ".." in posix.parts or "\\" in member.name:
                raise ManifestError("archive member escapes root: {0}".format(member.name))
            if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                raise ManifestError("archive member is not a regular file or directory: {0}".format(member.name))
            if not (member.isfile() or member.isdir()):
                raise ManifestError("unsupported archive member type: {0}".format(member.name))
            parts = posix.parts
            if parts:
                top_levels.add(parts[0])
            target = (destination / posix).resolve()
            try:
                target.relative_to(dest_root)
            except ValueError as exc:
                raise ManifestError("archive member escapes destination: {0}".format(member.name)) from exc
        if hasattr(tarfile, "data_filter"):
            archive.extractall(path=str(destination), filter="data")
        else:
            archive.extractall(path=str(destination))
    if len(top_levels) != 1:
        raise ManifestError("expected single top-level directory in {0}".format(archive_path.name))
    return destination / next(iter(top_levels))


def download_verified(url: str, destination: Path, expected_sha256: str, expected_size: int) -> Path:
    """Download an archive atomically and verify its exact size and SHA-256."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.is_file() and not destination.is_symlink():
        if destination.stat().st_size == expected_size and sha256_file(destination) == expected_sha256:
            return destination
    temporary = destination.with_name(destination.name + ".partial")
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "vx-python-source-build/1"})
        digest = hashlib.sha256()
        total = 0
        with urllib.request.urlopen(request, timeout=180) as response, temporary.open("wb") as handle:
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                handle.write(chunk)
                digest.update(chunk)
                total += len(chunk)
        if total != expected_size:
            raise ManifestError("downloaded size mismatch for {0}: {1} != {2}".format(destination.name, total, expected_size))
        if digest.hexdigest() != expected_sha256:
            raise ManifestError("downloaded SHA-256 mismatch for {0}".format(destination.name))
        temporary.replace(destination)
        return destination
    finally:
        if temporary.exists():
            temporary.unlink()


def fetch_sources(manifest: Dict[str, object], downloads_dir: Path) -> Dict[str, Path]:
    runtime = manifest["runtime"]
    deps = manifest["dependencies"]
    paths: Dict[str, Path] = {}
    for entry in [runtime] + list(deps):
        name = str(entry["archive_name"])
        paths[name] = download_verified(
            str(entry["source_url"]),
            downloads_dir / name,
            str(entry["sha256"]),
            int(entry["size"]),
        )
    return paths


def find_vs_toolchain() -> Tuple[Path, Path, str]:
    """Locate Visual Studio 2022 MSBuild.exe and vcvars64.bat via vswhere."""
    vswhere = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / (
        "Microsoft Visual Studio/Installer/vswhere.exe"
    )
    if not vswhere.is_file():
        raise ManifestError("vswhere.exe not found; install Visual Studio 2022 with C++ build tools")
    install_root = subprocess.check_output(
        [
            str(vswhere),
            "-latest",
            "-products",
            "*",
            "-version",
            "[17.0,18.0)",
            "-requires",
            "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
            "-property",
            "installationPath",
        ],
        universal_newlines=True,
    ).strip()
    if not install_root:
        raise ManifestError("Visual Studio 2022 with C++ x64 build tools was not found")
    msbuild = Path(install_root) / "MSBuild/Current/Bin/MSBuild.exe"
    if not msbuild.is_file():
        raise ManifestError("MSBuild.exe missing under detected Visual Studio 2022 installation")
    vcvars = Path(install_root) / "VC/Auxiliary/Build/vcvars64.bat"
    if not vcvars.is_file():
        raise ManifestError("vcvars64.bat missing under detected Visual Studio 2022 installation")
    version = subprocess.check_output(
        [
            str(vswhere),
            "-latest",
            "-products",
            "*",
            "-version",
            "[17.0,18.0)",
            "-requires",
            "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
            "-property",
            "installationVersion",
        ],
        universal_newlines=True,
    ).strip()
    return msbuild, vcvars, version


def windows_short_path(path: Path) -> str:
    """Return an 8.3 short path when available (avoids spaces in unquoted MSBuild props)."""
    if os.name != "nt":
        return str(path)
    import ctypes

    buf = ctypes.create_unicode_buffer(32768)
    length = ctypes.windll.kernel32.GetShortPathNameW(str(path), buf, len(buf))
    if 0 < length < len(buf):
        return buf.value
    return str(path)


def _quote_cmd_value(value: str) -> str:
    # CommandLineToArgvW treats \" as an escaped quote; double trailing backslashes
    # immediately preceding the closing quote.
    escaped = re.sub(r"(\\+)$", r"\1\1", value)
    return '"{0}"'.format(escaped)


def format_cmd_args(command: Sequence[object]) -> str:
    """Quote command tokens safely for cmd.exe / Windows CommandLineToArgvW."""
    parts = []
    for token in command:
        text = str(token)
        if " " in text or '"' in text:
            if text.startswith("/p:") and "=" in text:
                key, val = text.split("=", 1)
                parts.append("{0}={1}".format(key, _quote_cmd_value(val.strip('"'))))
            else:
                parts.append(_quote_cmd_value(text))
        else:
            parts.append(text)
    return " ".join(parts)


def build_repro_env(reproducibility_flags: Sequence[str]) -> Dict[str, str]:
    """Build MSVC compiler/linker env vars for declared reproducibility flags."""
    flags = [str(flag) for flag in reproducibility_flags if str(flag).strip()]
    if not flags:
        return {}
    joined = " ".join(flags)
    return {"CL": joined, "_LINK_": joined}


def run_with_vcvars(
    vcvars: Path,
    command: Sequence[object],
    *,
    cwd: Path,
    extra_path_entries: Optional[Sequence[Path]] = None,
    extra_env: Optional[Dict[str, str]] = None,
) -> None:
    """Run a command inside the x64 Visual Studio developer environment."""
    import tempfile

    sys_root = os.environ.get("SystemRoot", r"C:\Windows")
    path_entries = [str(entry) for entry in (extra_path_entries or ())]
    path_entries.extend([
        os.path.join(sys_root, "System32"),
        sys_root,
        os.path.join(sys_root, "System32", "Wbem"),
        os.path.join(sys_root, "System32", "WindowsPowerShell", "v1.0"),
    ])
    clean_env = dict(os.environ)
    clean_env["PATH"] = os.pathsep.join(path_entries)
    if extra_env:
        clean_env.update(extra_env)
    with tempfile.TemporaryDirectory(prefix="vx-py3717-cmd-") as tmp:
        batch = Path(tmp) / "run.cmd"
        batch.write_text(
            '@echo off\r\n'
            'call "{0}" >nul\r\n'
            'if errorlevel 1 exit /b %errorlevel%\r\n'
            '{1}\r\n'.format(vcvars, format_cmd_args(command)),
            encoding="utf-8",
        )
        subprocess.run(["cmd", "/d", "/c", str(batch)], check=True, cwd=str(cwd), env=clean_env)


def find_windows_sdk_version(minimum: str) -> str:
    kits_include = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Windows Kits/10/Include"
    if not kits_include.is_dir():
        raise ManifestError("Windows 10/11 SDK Include directory not found")

    def parse_ver(text: str) -> Tuple[int, ...]:
        return tuple(int(part) for part in text.split("."))

    candidates = []
    min_tuple = parse_ver(minimum)
    for child in kits_include.iterdir():
        if child.is_dir() and all(part.isdigit() for part in child.name.split(".")):
            if parse_ver(child.name) >= min_tuple:
                candidates.append(child.name)
    if not candidates:
        raise ManifestError("no Windows SDK >= {0} found".format(minimum))
    candidates.sort(key=parse_ver)
    return candidates[-1]


def is_msys_perl(perl_path: Path) -> bool:
    """Detect MSYS2/Cygwin Perl, which breaks OpenSSL Configure for nmake."""
    lower = str(perl_path).replace("/", "\\").lower()
    if "\\git\\usr\\bin\\perl.exe" in lower or "\\msys" in lower:
        return True
    try:
        out = subprocess.check_output(
            [str(perl_path), "-V:osname"],
            universal_newlines=True,
            stderr=subprocess.DEVNULL,
        )
        return "msys" in out.lower() or "cygwin" in out.lower()
    except (OSError, subprocess.CalledProcessError):
        return False


def find_perl() -> Optional[Path]:
    """Locate native Windows Perl (required by OpenSSL 1.1.1u nmake Configure)."""
    candidates = []
    found = shutil.which("perl")
    if found:
        candidates.append(Path(found))
    candidates.append(Path(r"C:\Strawberry\perl\bin\perl.exe"))
    for candidate in candidates:
        if candidate.is_file() and not is_msys_perl(candidate):
            return candidate
    return None


def copy_tree_no_links(source: Path, destination: Path, *, exclude_dirs: Optional[set] = None) -> None:
    exclude = exclude_dirs or set()
    for root, dirs, files in os.walk(str(source)):
        dirs[:] = sorted(d for d in dirs if d not in exclude)
        rel = Path(root).relative_to(source)
        target_dir = destination / rel
        target_dir.mkdir(parents=True, exist_ok=True)
        for filename in sorted(files):
            src_file = Path(root) / filename
            if src_file.is_symlink():
                raise ManifestError("unexpected symlink in build output: {0}".format(filename))
            shutil.copy2(str(src_file), str(target_dir / filename))


def write_sha256sums(root: Path, output: Path) -> int:
    """Write deterministic LF-terminated sha256sums.txt for all files under root."""
    lines = []
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        if path.resolve() == output.resolve():
            continue
        rel = path.relative_to(root).as_posix()
        lines.append("{0}  {1}".format(sha256_file(path), rel))
    output.write_text("\n".join(lines) + "\n", encoding="ascii", newline="\n")
    return len(lines)


def build_plan(manifest: Dict[str, object], work_dir: Path, *, with_openssl: bool) -> Dict[str, object]:
    toolchain = manifest["toolchain"]
    deps = [d for d in manifest["dependencies"] if with_openssl or d["name"] != "openssl"]
    return {
        "mode": "dry-run",
        "artifact_id": manifest["artifact_id"],
        "runtime_version": manifest["runtime"]["version"],
        "build_revision": manifest["build_revision"],
        "distribution_status": manifest["distribution_status"],
        "with_openssl": with_openssl,
        "archives_to_fetch": [manifest["runtime"]["archive_name"]] + [d["archive_name"] for d in deps],
        "msbuild_properties": {
            "Configuration": toolchain["configuration"],
            "Platform": toolchain["msbuild_platform"],
            "PlatformToolset": toolchain["platform_toolset"],
            "IncludeExternals": "true",
            "IncludeSSL": "true" if with_openssl else "false",
            "IncludeTkinter": "false",
            "IncludeTests": "false",
            "UseTestMarker": "false",
        },
        "reproducibility_flags": list(toolchain.get("reproducibility_flags", [])),
        "work_dir_name": work_dir.name,
        "will_modify_historical_3_7_9": False,
        "will_publish_binaries": False,
    }


def _require_file(path: Path, label: str) -> Path:
    if not path.is_file() or path.is_symlink():
        raise ManifestError("missing required build artifact ({0}): {1}".format(label, path.name))
    return path


def stage_payload(
    manifest: Dict[str, object],
    manifest_path: Path,
    source_dir: Path,
    externals_dir: Path,
    stage_root: Path,
    *,
    with_openssl: bool,
    vs_version: str,
    sdk_version: str,
    package_py_path: Path,
) -> Dict[str, object]:
    """Assemble a clean, symlink-free Rez-ready payload directory."""
    if stage_root.exists():
        shutil.rmtree(str(stage_root))
    install_dir = stage_root / "payload" / "install"
    dlls_dir = install_dir / "DLLs"
    libs_dir = install_dir / "libs"
    include_dir = install_dir / "include"
    lib_dir = install_dir / "Lib"
    notices_dir = stage_root / "payload" / "licenses"
    for directory in (install_dir, dlls_dir, libs_dir, include_dir, lib_dir, notices_dir):
        directory.mkdir(parents=True, exist_ok=True)

    build_out = source_dir / "PCbuild" / "amd64"
    for name in REQUIRED_INSTALL_FILES:
        src = _require_file(build_out / name, "install")
        shutil.copy2(str(src), str(install_dir / name))
    for name in OPTIONAL_INSTALL_FILES:
        candidate = build_out / name
        if candidate.is_file() and not candidate.is_symlink():
            shutil.copy2(str(candidate), str(install_dir / name))
    for pattern in ("*.pyd", "libcrypto-*.dll", "libssl-*.dll", "sqlite3.dll"):
        for item in sorted(build_out.glob(pattern)):
            shutil.copy2(str(item), str(dlls_dir / item.name))
    for name in REQUIRED_DLLS_FILES:
        _require_file(dlls_dir / name, "dlls")
    if with_openssl:
        for name in REQUIRED_OPENSSL_DLLS:
            _require_file(dlls_dir / name, "openssl-dlls")
        if not list(dlls_dir.glob("libcrypto-*.dll")):
            raise ManifestError("missing required build artifact (openssl-dlls): libcrypto-*.dll")
        if not list(dlls_dir.glob("libssl-*.dll")):
            raise ManifestError("missing required build artifact (openssl-dlls): libssl-*.dll")
    for item in sorted(build_out.glob("*.lib")):
        shutil.copy2(str(item), str(libs_dir / item.name))
    for name in REQUIRED_LIBS_FILES:
        _require_file(libs_dir / name, "libs")

    copy_tree_no_links(source_dir / "Lib", lib_dir, exclude_dirs=SKIP_DIRS | {"test"})
    venv_nt_dir = lib_dir / "venv" / "scripts" / "nt"
    venv_nt_dir.mkdir(parents=True, exist_ok=True)
    for src_name, dst_name in REQUIRED_VENV_LAUNCHERS:
        launcher = _require_file(build_out / src_name, "venv-launcher")
        shutil.copy2(str(launcher), str(venv_nt_dir / dst_name))
    copy_tree_no_links(source_dir / "Include", include_dir, exclude_dirs=SKIP_DIRS)
    _require_file(include_dir / "Python.h", "include")
    pyconfig = _require_file(source_dir / "PC" / "pyconfig.h", "include")
    shutil.copy2(str(pyconfig), str(include_dir / "pyconfig.h"))

    # Retain component licenses from the pinned source archives (no local paths).
    cpython_license = _require_file(source_dir / "LICENSE", "license:cpython")
    shutil.copy2(str(cpython_license), str(notices_dir / "LICENSE.cpython.txt"))
    for dep in manifest["dependencies"]:
        if not with_openssl and dep["name"] == "openssl":
            continue
        dep_root = externals_dir / str(dep["externals_dir_name"])
        license_files = list(dep.get("license_files", []))
        for idx, rel_license in enumerate(license_files):
            src = _require_file(dep_root / rel_license, "license:{0}".format(dep["name"]))
            if len(license_files) == 1:
                dst_name = "LICENSE.{0}.txt".format(dep["name"])
            else:
                dst_name = "LICENSE.{0}.{1}-{2}".format(
                    dep["name"],
                    idx + 1,
                    PurePosixPath(rel_license).name,
                )
            shutil.copy2(str(src), str(notices_dir / dst_name))

    # Copy pinned package.py unchanged.
    shutil.copy2(str(package_py_path), str(stage_root / "package.py"))

    provenance = {
        "schema_version": 1,
        "artifact_id": manifest["artifact_id"],
        "runtime_version": manifest["runtime"]["version"],
        "build_revision": manifest["build_revision"],
        "distribution_status": manifest["distribution_status"],
        "upstream_security_maintenance": manifest["upstream_security_maintenance"],
        "manifest_sha256": sha256_file(manifest_path),
        "runtime_source_sha256": manifest["runtime"]["sha256"],
        "runtime_git_commit": manifest["runtime"]["git_commit"],
        "toolchain": {
            "platform_toolset": manifest["toolchain"]["platform_toolset"],
            "visual_studio_version": vs_version,
            "windows_sdk_version": sdk_version,
            "configuration": manifest["toolchain"]["configuration"],
            "msbuild_platform": manifest["toolchain"]["msbuild_platform"],
            "openssl_enabled": with_openssl,
            "openssl_configure_mode": manifest["toolchain"]["openssl_configure_mode"] if with_openssl else "disabled",
            "tkinter_enabled": False,
            "reproducibility_flags": list(manifest["toolchain"].get("reproducibility_flags", [])),
        },
        "dependencies": [
            {
                "name": dep["name"],
                "version": dep["version"],
                "git_commit": dep["git_commit"],
                "sha256": dep["sha256"],
                "license": dep["license"],
            }
            for dep in manifest["dependencies"]
            if with_openssl or dep["name"] != "openssl"
        ],
    }
    prov_path = stage_root / "payload" / "BUILD-PROVENANCE.json"
    prov_path.write_text(json.dumps(provenance, indent=2) + "\n", encoding="utf-8", newline="\n")

    file_count = write_sha256sums(stage_root, stage_root / "sha256sums.txt")
    return {"stage_files": file_count, "provenance": provenance}


def run_build(
    manifest_path: Path,
    package_py_path: Path,
    work_dir: Path,
    stage_root: Path,
    *,
    with_openssl: bool,
    fetch_only: bool,
    dry_run: bool,
) -> Dict[str, object]:
    validate_manifest(manifest_path, package_py_path=package_py_path)
    manifest = read_json(manifest_path)

    if dry_run:
        return build_plan(manifest, work_dir, with_openssl=with_openssl)

    downloads_dir = work_dir / "downloads"
    archives = fetch_sources(manifest, downloads_dir)
    if fetch_only:
        return {
            "status": "sources-fetched-and-verified",
            "archive_count": len(archives),
            "distribution_status": manifest["distribution_status"],
        }

    if os.name != "nt":
        raise ManifestError("Windows x64 source build must run on a Windows host")

    msbuild, vcvars, vs_version = find_vs_toolchain()
    toolchain = manifest["toolchain"]
    sdk_version = find_windows_sdk_version(str(toolchain["minimum_windows_sdk_version"]))
    perl = find_perl() if with_openssl else None
    if with_openssl and perl is None:
        raise ManifestError("perl is required to build OpenSSL 1.1.1u from source (or pass --no-openssl)")

    extract_dir = work_dir / "src"
    if extract_dir.exists():
        shutil.rmtree(str(extract_dir))
    extract_dir.mkdir(parents=True, exist_ok=True)

    runtime_archive = downloads_dir / str(manifest["runtime"]["archive_name"])
    cpython_src = safe_extract_tar(runtime_archive, extract_dir / "cpython")
    externals_dir = cpython_src / "externals"
    externals_dir.mkdir(parents=True, exist_ok=True)

    for dep in manifest["dependencies"]:
        if not with_openssl and dep["name"] == "openssl":
            continue
        dep_archive = downloads_dir / str(dep["archive_name"])
        extracted = safe_extract_tar(dep_archive, extract_dir / "deps" / str(dep["name"]))
        extracted.replace(externals_dir / str(dep["externals_dir_name"]))

    common_props = [
        "/nologo",
        "/v:m",
        "/p:Configuration={0}".format(toolchain["configuration"]),
        "/p:Platform={0}".format(toolchain["msbuild_platform"]),
        "/p:PlatformToolset={0}".format(toolchain["platform_toolset"]),
        "/p:WindowsTargetPlatformVersion={0}".format(sdk_version),
        # Keep the trailing backslash because CPython 3.7.17 PCbuild/python.props
        # concatenates $(ExternalsDir) directly without HasTrailingSlash;
        # _quote_cmd_value doubles it when quoting paths containing spaces.
        "/p:ExternalsDir={0}\\".format(externals_dir),
    ]
    repro_env = build_repro_env(toolchain.get("reproducibility_flags", []))
    pcbuild = cpython_src / "PCbuild"

    if with_openssl and perl is not None:
        # Use 8.3 short path (or quoted fallback) for OpenSSL's unquoted $(Perl).
        # Clean the environment PATH before vcvars so cmd.exe never overflows 8191 chars,
        # while keeping native Perl's directory visible for its helper DLLs/tools.
        perl_prop = windows_short_path(perl)
        openssl_cmd = [
            str(msbuild),
            str(pcbuild / "openssl.vcxproj"),
            "/t:Build",
            "/p:Perl={0}".format(perl_prop),
        ] + common_props
        run_with_vcvars(
            vcvars,
            openssl_cmd,
            cwd=pcbuild,
            extra_path_entries=[perl.parent],
            extra_env=repro_env,
        )

    build_cmd = [
        str(msbuild),
        str(pcbuild / "pcbuild.proj"),
        "/t:Build",
        "/m",
        "/p:IncludeExternals=true",
        "/p:IncludeSSL={0}".format("true" if with_openssl else "false"),
        "/p:IncludeTkinter=false",
        "/p:IncludeTests=false",
        "/p:UseTestMarker=false",
    ] + common_props
    run_with_vcvars(vcvars, build_cmd, cwd=pcbuild, extra_env=repro_env)

    stage_info = stage_payload(
        manifest,
        manifest_path,
        cpython_src,
        externals_dir,
        stage_root,
        with_openssl=with_openssl,
        vs_version=vs_version,
        sdk_version=sdk_version,
        package_py_path=package_py_path,
    )
    return {
        "status": "local-source-build-staged-not-distributed",
        "artifact_id": manifest["artifact_id"],
        "visual_studio_version": vs_version,
        "windows_sdk_version": sdk_version,
        "openssl_enabled": with_openssl,
        "stage_files": stage_info["stage_files"],
        "distribution_status": manifest["distribution_status"],
    }


def main() -> int:
    here = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=here / "build-manifest.json")
    parser.add_argument("--package-py", type=Path, default=here / "package.py")
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--stage-dir", type=Path)
    parser.add_argument("--fetch-only", action="store_true")
    parser.add_argument("--no-openssl", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    stage_dir = args.stage_dir if args.stage_dir else (args.work_dir / "stage")
    result = run_build(
        args.manifest.resolve(),
        args.package_py.resolve(),
        args.work_dir.resolve(),
        stage_dir.resolve(),
        with_openssl=not args.no_openssl,
        fetch_only=args.fetch_only,
        dry_run=args.dry_run,
    )
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ManifestError, OSError, subprocess.CalledProcessError, ValueError, KeyError, TypeError) as exc:
        raise SystemExit("source build failed ({0}): {1}".format(type(exc).__name__, exc))
