#!/usr/bin/env bash
set -euo pipefail

echo "=== Verifying python3.7 ==="
py_ver="$(python3.7 --version 2>&1)"
echo "$py_ver"
[[ "$py_ver" == *"Python 3.7.9"* ]]

echo "=== Verifying stdlib + TLS modules and absence of disputed modules ==="
python3.7 - <<'PY'
import bz2, ctypes, hashlib, importlib.util, lzma, sqlite3, ssl, sys, venv, zlib
assert sys.version_info[:3] == (3, 7, 9), sys.version_info
print("stdlib OK:", ssl.OPENSSL_VERSION, "sqlite3", sqlite3.sqlite_version)
for forbidden in ("_dbm", "_gdbm", "_bsddb", "readline"):
    spec = importlib.util.find_spec(forbidden)
    assert spec is None, f"Forbidden module present: {forbidden} -> {spec}"
print("disputed modules absent: _dbm, _gdbm, _bsddb, readline")
PY

echo "=== Verifying zero linked libdb / libgdbm / libreadline in /opt/vx-python37 ==="
dyn_targets="$(find /opt/vx-python37/bin/python3.7 /opt/vx-python37/lib -maxdepth 3 \( -name '*.so' -o -name '*.so.*' -o -name 'python3.7' \) 2>/dev/null || true)"
ldd_out="$(echo "$dyn_targets" | xargs -r ldd 2>&1 || true)"
if echo "$ldd_out" | grep -Eiq 'lib(db|gdbm|readline)(\.|-|[0-9])'; then
  echo "ERROR: disputed shared library linked:" >&2
  echo "$ldd_out" | grep -Ei 'lib(db|gdbm|readline)(\.|-|[0-9])' >&2
  exit 1
fi
echo "linked library check OK"

echo "=== Verifying clean venv + pip ==="
rm -rf /tmp/py37-smoke-venv
python3.7 -m venv /tmp/py37-smoke-venv
/tmp/py37-smoke-venv/bin/python -m pip --version
/tmp/py37-smoke-venv/bin/python -m pip install --no-cache-dir --no-index \
  --find-links=/opt/vx-python37-wheelhouse --require-hashes \
  -r /opt/vx-python37-wheelhouse/requirements.txt

echo "=== Verifying native cp37 C extension wheel build + install ==="
ext_dir="$(mktemp -d)"
trap 'rm -rf -- "$ext_dir" /tmp/py37-smoke-venv' EXIT
cat > "${ext_dir}/smokeext.c" <<'EOF'
#define PY_SSIZE_T_CLEAN
#include <Python.h>
static PyObject *add_one(PyObject *self, PyObject *args) {
    long x;
    if (!PyArg_ParseTuple(args, "l", &x)) return NULL;
    return PyLong_FromLong(x + 1);
}
static PyMethodDef Methods[] = {
    {"add_one", add_one, METH_VARARGS, "Add one."},
    {NULL, NULL, 0, NULL}
};
static struct PyModuleDef moduledef = {
    PyModuleDef_HEAD_INIT, "smokeext", NULL, -1, Methods
};
PyMODINIT_FUNC PyInit_smokeext(void) { return PyModule_Create(&moduledef); }
EOF
cat > "${ext_dir}/setup.py" <<'EOF'
from setuptools import Extension, setup
setup(name="smokeext", version="0.1.0", ext_modules=[Extension("smokeext", ["smokeext.c"])])
EOF
(cd "${ext_dir}" && /tmp/py37-smoke-venv/bin/python -m pip wheel --no-deps --no-build-isolation -w dist .)
/tmp/py37-smoke-venv/bin/python -m pip install --no-deps "${ext_dir}"/dist/smokeext-0.1.0-*.whl
/tmp/py37-smoke-venv/bin/python -c "import smokeext; assert smokeext.add_one(41) == 42; print('cp37 native wheel OK')"
rm -rf -- "${ext_dir}" /tmp/py37-smoke-venv
trap - EXIT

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
