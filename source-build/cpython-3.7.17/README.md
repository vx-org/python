# CPython 3.7.17 Source-Build Compatibility Path (Windows x64)

This directory defines an independently maintained, reproducible source-build
path for **CPython 3.7.17** on Windows x64 (`x86_64-pc-windows-msvc`). It is
strictly separate from the immutable historical **CPython 3.7.9** mirror in the
repository root (`recipe.json`, `package.py`, `intake-assets.json`, `metadata/`).

> **Distribution status: recipe-only (`not distributed`).**
> No new binaries are published or distributed from this path until the license
> audit (issue `#5`) is resolved or a reviewed lawful dependency closure is
> approved.

## Compatibility and Security Policy

- **No upstream security maintenance:** CPython 3.7 reached end-of-life on
  2023-06-27, and OpenSSL 1.1.1 reached end-of-life on 2023-09-11. This build
  path exists solely for legacy compatibility workloads.
- **No silent replacement:** `source-build/cpython-3.7.17/package.py` targets
  version `3.7.17` with explicit `build_revision = 1` in
  `build-manifest.json`. It never overwrites or replaces `3.7.9`.
- **Single-target start:** Only `x86_64-pc-windows-msvc` is defined initially.
  Linux x64, macOS x64, and ARM64 targets remain marked `unsupported` until the
  first Windows x64 build and license audit close.
- **Bundled pip policy:** Standard-library `ensurepip` is preserved, while
  smoke tests create virtual environments with `venv.EnvBuilder(with_pip=False)`
  and perform no network fetches.
- **Environment policy:** `package.py` prepends only `{root}/payload/install`
  to `PATH` and never sets `PYTHONHOME` or `PYTHONPATH`.

## Dependency Closure (Windows x64)

Every runtime input is pinned by exact Git commit SHA, HTTPS URL, byte size,
and SHA-256 checksum in [`build-manifest.json`](build-manifest.json):

| Component | Version | License | Notes |
| --- | --- | --- | --- |
| CPython | `3.7.17` (`v3.7.17`) | `PSF-2.0` | Official `Python-3.7.17.tar.xz` (companion `.asc`/`.sigstore` URLs recorded) |
| bzip2 | `1.0.8` | `bzip2-1.0.6` | Pinned `python/cpython-source-deps` commit |
| sqlite | `3.31.1.0` | `blessing` | Pinned `python/cpython-source-deps` commit |
| xz | `5.2.2` | `0BSD AND GPL-2.0-or-later AND LGPL-2.1-or-later` | Pinned `python/cpython-source-deps` commit |
| zlib | `1.2.12` | `Zlib` | Pinned `python/cpython-source-deps` commit |
| OpenSSL | `1.1.1u` | `OpenSSL` | Built from source with `no-asm` (EOL upstream; see policy above) |

Explicitly excluded from the Windows x64 closure:

- **Berkeley DB (`bdb`):** not built on Windows x64 CPython; historical audit
  remains tracked in issue `#5`.
- **GNU Readline (`readline`)** and **gettext:** Unix-only.
- **Tcl/Tk (`tcltk`):** disabled in the initial minimal build
  (`/p:IncludeTkinter=false`).
- **Prebuilt OpenSSL binaries (`openssl-bin`):** excluded in favor of compiling
  from the pinned `openssl-1.1.1u` source archive.
- **NASM:** avoided by using OpenSSL's `no-asm` configuration.

## Reproducibility Notes

- Visual Studio 2022 (`v143` toolset) is passed explicitly via
  `/p:PlatformToolset=v143` because CPython 3.7.17's `PCbuild/python.props`
  predates VS 2022 auto-detection.
- `build_windows.py` resets `PATH` to minimal Windows system directories
  before calling `vcvars64.bat` so long ambient `PATH` strings never overflow
  `cmd.exe`'s 8191-character limit.
- Building OpenSSL `1.1.1u` from source requires **native Windows Perl**
  (e.g. Strawberry Perl). MSYS2 Git Perl resolves `@INC` with POSIX paths and
  fails OpenSSL's `Configure` for `nmake` Makefiles.
- `sha256sums.txt` uses sorted POSIX relative paths and LF line endings.
- PE/COFF timestamps, import libraries, and PDBs can still vary across rebuilds
  unless identical toolchain patch levels, absolute build roots, and `/Brepro`
  settings are used.
- `payload/BUILD-PROVENANCE.json` records manifest SHA-256, toolchain versions,
  and dependency pins without embedding local usernames, hostnames, or absolute
  paths.

## Relationship to Other Work

- **Historical `3.7.9` intake:** untouched. `verify_intake.py` continues to
  validate all 27 historical archives, 98 metadata files, and root `package.py`.
- **Linux builder image (PR `#8`):** `docker/Dockerfile.py37-builder` packages
  the historical `3.7.9` Linux archive with Rust/maturin for `cp37` wheel
  builds. This directory does not modify or duplicate that workflow.

## Commands (Local Verification Only)

```bash
# 1. Validate manifest, AST-check package.py, and confirm 3.7.9 is untouched
vx python source-build/cpython-3.7.17/validate_manifest.py --repo-root .

# 2. Preview the Windows x64 build plan without downloading or compiling
vx python source-build/cpython-3.7.17/build_windows.py --work-dir <scratch-dir> --dry-run

# 3. Fetch and verify pinned source archives (no prebuilt interpreter)
vx python source-build/cpython-3.7.17/build_windows.py --work-dir <scratch-dir> --fetch-only

# 4. Build and stage locally (outside the git working tree)
vx python source-build/cpython-3.7.17/build_windows.py --work-dir <scratch-dir> --stage-dir <stage-dir>

# 5. Run isolated native smoke, cp37 extension compile/load, and TOML fixture
vx python source-build/cpython-3.7.17/verify_runtime.py --python <stage-dir>/payload/install/python.exe
```
