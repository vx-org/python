"""Native smoke and ecosystem acceptance checks for source-built CPython 3.7.17.

Compatible with Python 3.7+ using only the standard library. Runs against a
built Windows x64 interpreter with PYTHONHOME, PYTHONPATH, and ambient Python
excluded. Also provides an isolated TOML quoted-key / unrelated-server fixture
check inspired by dcc-mcp-blender host-config preservation tests.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List, Tuple

EXPECTED_VERSION = (3, 7, 17)

TOML_FIXTURE = (
    '[mcp_servers.unrelated]\n'
    'command = "uvx"\n'
    'args = ["unrelated-mcp"]\n'
    '\n'
    '[mcp_servers."quoted.server"]\n'
    'url = "http://127.0.0.1:9999/mcp"\n'
    'startup_timeout_sec = 30\n'
)

HEADER_RE = re.compile(r'^\s*\[([^\]]+)\]\s*(?:#.*)?$')


def parse_toml_key_path(raw: str) -> List[str]:
    """Minimal stdlib-only TOML table-header key parser for quoted & bare keys."""
    keys: List[str] = []
    index = 0
    length = len(raw)
    while index < length:
        while index < length and raw[index] in " \t":
            index += 1
        if index >= length:
            break
        if raw[index] == '"':
            index += 1
            chars: List[str] = []
            while index < length and raw[index] != '"':
                if raw[index] == "\\" and index + 1 < length:
                    index += 1
                    nxt = raw[index]
                    chars.append({"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\"}.get(nxt, nxt))
                else:
                    chars.append(raw[index])
                index += 1
            if index >= length or raw[index] != '"':
                raise ValueError("unterminated double-quoted TOML key")
            index += 1
            keys.append("".join(chars))
        elif raw[index] == "'":
            index += 1
            start = index
            while index < length and raw[index] != "'":
                index += 1
            if index >= length or raw[index] != "'":
                raise ValueError("unterminated single-quoted TOML key")
            keys.append(raw[start:index])
            index += 1
        else:
            start = index
            while index < length and raw[index] not in " .\t":
                index += 1
            if start == index:
                raise ValueError("empty bare TOML key")
            keys.append(raw[start:index])
        while index < length and raw[index] in " \t":
            index += 1
        if index < length:
            if raw[index] != ".":
                raise ValueError("expected '.' between TOML key segments")
            index += 1
    return keys


def merge_toml_mcp_server(content: str, server_name: str, url: str) -> str:
    """Append a new server entry while preserving existing tables verbatim."""
    existing: Dict[str, List[str]] = {}
    for line in content.splitlines():
        match = HEADER_RE.match(line)
        if not match:
            continue
        path = parse_toml_key_path(match.group(1))
        if len(path) == 2 and path[0] == "mcp_servers":
            existing[path[1]] = path
    if server_name in existing:
        return content
    quoted = server_name.replace("\\", "\\\\").replace('"', '\\"')
    block = '\n[mcp_servers."{0}"]\nurl = "{1}"\n'.format(quoted, url)
    sep = "" if content.endswith("\n") else "\n"
    return content + sep + block


def run_toml_fixture_check() -> Dict[str, object]:
    """Verify quoted-key TOML parsing and unrelated-server preservation in temp dir."""
    with tempfile.TemporaryDirectory(prefix="vx-py3717-toml-") as tmp:
        cfg = Path(tmp) / "config.toml"
        cfg.write_text(TOML_FIXTURE, encoding="utf-8")
        original = cfg.read_text(encoding="utf-8")
        merged = merge_toml_mcp_server(original, "blender", "http://127.0.0.1:18765/mcp")
        cfg.write_text(merged, encoding="utf-8")
        updated = cfg.read_text(encoding="utf-8")
        headers: List[Tuple[str, ...]] = []
        for line in updated.splitlines():
            match = HEADER_RE.match(line)
            if match:
                headers.append(tuple(parse_toml_key_path(match.group(1))))
        assert ("mcp_servers", "unrelated") in headers
        assert ("mcp_servers", "quoted.server") in headers
        assert ("mcp_servers", "blender") in headers
        assert 'args = ["unrelated-mcp"]' in updated
        assert 'startup_timeout_sec = 30' in updated
        # Idempotent on repeat run.
        assert merge_toml_mcp_server(updated, "blender", "http://127.0.0.1:18765/mcp") == updated
    return {"status": "ok", "servers_found": [h[1] for h in headers]}


SMOKE_SNIPPET = r"""
import bz2
import ctypes
import ensurepip
import hashlib
import json
import lzma
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import sysconfig
import tempfile
import venv
import zlib

expect_ssl = os.environ.get("VX_EXPECT_SSL", "1") == "1"
assert sys.version_info[:3] == (3, 7, 17), sys.version_info
assert sys.implementation.name == "cpython"
assert "PYTHONHOME" not in os.environ
assert "PYTHONPATH" not in os.environ

install_root = Path(sys.executable).resolve().parent
assert Path(sys.prefix).resolve() == install_root
assert Path(sys.base_prefix).resolve() == install_root

include_dir = Path(sysconfig.get_path("include"))
assert (include_dir / "Python.h").is_file()
assert (include_dir / "pyconfig.h").is_file()
assert (install_root / "libs" / "python37.lib").is_file()
assert (install_root / "vcruntime140.dll").is_file()
assert Path(sysconfig.get_path("stdlib"), "os.py").is_file()
assert Path(sysconfig.get_path("stdlib"), "venv", "__init__.py").is_file()

assert ensurepip.version()
assert hashlib.sha256(b"vx-python-3717").hexdigest()
assert zlib.decompress(zlib.compress(b"zlib-ok")) == b"zlib-ok"
assert bz2.decompress(bz2.compress(b"bz2-ok")) == b"bz2-ok"
assert lzma.decompress(lzma.compress(b"lzma-ok")) == b"lzma-ok"
assert ctypes.sizeof(ctypes.c_void_p) == 8

with sqlite3.connect(":memory:") as conn:
    assert conn.execute("select 3 + 7 + 17").fetchone() == (27,)

openssl_version = None
if expect_ssl:
    import ssl
    openssl_version = ssl.OPENSSL_VERSION
    assert openssl_version

with tempfile.TemporaryDirectory(prefix="vx-py3717-venv-") as tmp:
    env_dir = Path(tmp) / "env"
    venv.EnvBuilder(with_pip=False).create(str(env_dir))
    venv_exe = env_dir / "Scripts" / "python.exe"
    assert venv_exe.is_file()
    out = subprocess.check_output(
        [
            str(venv_exe),
            "-I",
            "-c",
            "import json,sys;print(json.dumps([list(sys.version_info[:3]),sys.prefix,sys.base_prefix]))",
        ],
        universal_newlines=True,
    )
    ver, prefix, base_prefix = json.loads(out)
    assert ver == [3, 7, 17]
    assert Path(prefix).resolve() == env_dir.resolve()
    assert Path(base_prefix).resolve() == install_root

print(json.dumps({
    "version": ".".join(str(x) for x in sys.version_info[:3]),
    "openssl_version": openssl_version,
    "sqlite_version": sqlite3.sqlite_version,
    "venv_ok": True,
    "relocation_ok": True,
}))
"""


NATIVE_EXT_C = r"""
#define PY_SSIZE_T_CLEAN
#include <Python.h>

static PyObject *add_pair(PyObject *self, PyObject *args) {
    long a, b;
    if (!PyArg_ParseTuple(args, "ll", &a, &b)) {
        return NULL;
    }
    return PyLong_FromLong(a + b);
}

static PyMethodDef SmokeMethods[] = {
    {"add_pair", add_pair, METH_VARARGS, "Add two integers."},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef smokemodule = {
    PyModuleDef_HEAD_INIT,
    "_vx_cp37_smoke",
    NULL,
    -1,
    SmokeMethods
};

PyMODINIT_FUNC PyInit__vx_cp37_smoke(void) {
    return PyModule_Create(&smokemodule);
}
"""


def find_vcvars64() -> Path:
    """Locate vcvars64.bat via vswhere.exe across VS 2022 editions/BuildTools."""
    vswhere = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / (
        "Microsoft Visual Studio/Installer/vswhere.exe"
    )
    if vswhere.is_file():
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
        if install_root:
            candidate = Path(install_root) / "VC/Auxiliary/Build/vcvars64.bat"
            if candidate.is_file():
                return candidate
    return Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / (
        "Microsoft Visual Studio/2022/Community/VC/Auxiliary/Build/vcvars64.bat"
    )


def run_native_extension_check(python_exe: Path, env: Dict[str, str]) -> Dict[str, object]:
    """Compile and import a minimal cp37 C extension against headers/python37.lib."""
    install_root = python_exe.resolve().parent
    include_dir = install_root / "include"
    libs_dir = install_root / "libs"
    vcvars = find_vcvars64()
    if not vcvars.is_file():
        raise FileNotFoundError(
            "vcvars64.bat not found; install Visual Studio 2022 C++ build tools "
            "or pass --skip-native-ext to explicitly skip native extension verification"
        )

    import shutil

    work = Path(tempfile.mkdtemp(prefix="vx-py3717-ext-"))
    try:
        src = work / "_vx_cp37_smoke.c"
        pyd = work / "_vx_cp37_smoke.cp37-win_amd64.pyd"
        src.write_text(NATIVE_EXT_C, encoding="utf-8")
        batch = work / "compile.cmd"
        batch.write_text(
            '@echo off\r\n'
            'call "{vcvars}" >nul\r\n'
            'cl /nologo /O2 /LD "{src}" /I"{inc}" /Fe:"{pyd}" /link /LIBPATH:"{libs}" python37.lib\r\n'.format(
                vcvars=vcvars,
                src=src,
                inc=include_dir,
                pyd=pyd,
                libs=libs_dir,
            ),
            encoding="ascii",
        )
        vcvars_env = dict(env)
        sys_root = vcvars_env.get("SystemRoot", r"C:\Windows")
        vcvars_env["PATH"] = os.pathsep.join([
            os.path.join(sys_root, "System32"),
            sys_root,
            os.path.join(sys_root, "System32", "Wbem"),
            os.path.join(sys_root, "System32", "WindowsPowerShell", "v1.0"),
        ])
        subprocess.run(["cmd", "/d", "/c", str(batch)], check=True, cwd=str(work), env=vcvars_env)
        assert pyd.is_file()
        code = (
            "import sys; sys.path.insert(0, {0!r}); "
            "import _vx_cp37_smoke as m; "
            "assert m.add_pair(19, 18) == 37; "
            "print(m.__file__)"
        ).format(str(work))
        completed = subprocess.check_output(
            [str(python_exe), "-I", "-c", code],
            env=env,
            universal_newlines=True,
        ).strip()
        return {"status": "ok", "module": Path(completed).name}
    finally:
        # On Windows, antivirus scanners may briefly hold newly built .pyd dirs.
        shutil.rmtree(str(work), ignore_errors=True)


def verify_interpreter(python_exe: Path, *, expect_ssl: bool, check_native_ext: bool) -> Dict[str, object]:
    clean_env = {
        "SystemRoot": os.environ.get("SystemRoot", r"C:\Windows"),
        "TEMP": os.environ.get("TEMP", ""),
        "TMP": os.environ.get("TMP", ""),
        "PATH": str(python_exe.resolve().parent),
        "VX_EXPECT_SSL": "1" if expect_ssl else "0",
    }
    raw = subprocess.check_output(
        [str(python_exe), "-I", "-c", SMOKE_SNIPPET],
        env=clean_env,
        universal_newlines=True,
    )
    smoke = json.loads(raw)
    toml_raw = subprocess.check_output(
        [str(python_exe), "-I", str(Path(__file__).resolve()), "--toml-fixture-only"],
        env=clean_env,
        universal_newlines=True,
    )
    toml_result = json.loads(toml_raw)["toml_fixture"]
    if toml_result.get("status") != "ok":
        raise RuntimeError("TOML fixture check failed: {0}".format(toml_result))
    ext_result = run_native_extension_check(python_exe, clean_env) if check_native_ext else {"status": "skipped"}
    return {
        "status": "VX_PYTHON_3717_SOURCE_SMOKE_OK",
        "smoke": smoke,
        "toml_fixture": toml_result,
        "native_extension": ext_result,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python", type=Path, help="Path to built python.exe")
    parser.add_argument("--no-ssl", action="store_true")
    parser.add_argument("--skip-native-ext", action="store_true")
    parser.add_argument("--toml-fixture-only", action="store_true")
    args = parser.parse_args()

    if args.toml_fixture_only:
        print(json.dumps({"toml_fixture": run_toml_fixture_check()}, indent=2))
        return 0
    if not args.python:
        parser.error("--python is required unless --toml-fixture-only is set")
    report = verify_interpreter(
        args.python.resolve(),
        expect_ssl=not args.no_ssl,
        check_native_ext=not args.skip_native_ext,
    )
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
