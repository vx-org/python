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

echo "=== Verifying pinned Rust/maturin cp37 toolchain ==="
python3.7 -m pytest --version
rustc_ver="$(rustc --version)"
echo "$rustc_ver"
[[ "$rustc_ver" == *"1.95"* ]]
cargo --version
maturin_ver="$(maturin --version)"
echo "$maturin_ver"
[[ "$maturin_ver" == *"1.15"* ]]
patchelf --version

echo "=== Verifying native compiler, linker, and auditwheel ==="
cc --version
gcc --version
auditwheel --version
tmp_dir="$(mktemp -d)"
trap 'rm -rf -- "$tmp_dir"' EXIT
printf 'fn main() {}\n' > "${tmp_dir}/smoke.rs"
rustc "${tmp_dir}/smoke.rs" -o "${tmp_dir}/smoke"
"${tmp_dir}/smoke"
rm -rf -- "$tmp_dir"
trap - EXIT

echo "ALL CHECKS PASSED"
