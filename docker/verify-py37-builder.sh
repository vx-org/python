#!/usr/bin/env bash
set -euo pipefail

echo "=== Verifying python3.7 ==="
py_ver="$(python3.7 --version 2>&1)"
echo "$py_ver"
[[ "$py_ver" == *"Python 3.7.9"* ]]

echo "=== Verifying stdlib modules ==="
python3.7 - <<'PY'
import bz2, ctypes, lzma, sqlite3, ssl, venv, zlib
print("stdlib OK:", ssl.OPENSSL_VERSION, sqlite3.sqlite_version)
PY

echo "=== Verifying clean venv + pip ==="
rm -rf /tmp/py37-smoke-venv
python3.7 -m venv /tmp/py37-smoke-venv
/tmp/py37-smoke-venv/bin/python -m pip --version
rm -rf /tmp/py37-smoke-venv

echo "=== Verifying build/test toolchain ==="
python3.7 -m pytest --version
rustc --version
cargo --version
maturin --version
patchelf --version
echo "ALL CHECKS PASSED"
